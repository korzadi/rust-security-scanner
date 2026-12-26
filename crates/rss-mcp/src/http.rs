//! Streamable HTTP transport for the MCP server.
//!
//! Implements JSON-RPC request/response over `POST /mcp`, opaque
//! `Mcp-Session-Id` session tracking, `DELETE /mcp` session termination,
//! bearer-token authentication, bounded request bodies, bounded in-memory
//! session state and a fixed-window per-token rate limit. TLS can be enabled by
//! serving the returned router with [`rss_api::serve_router_tls`].

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::DefaultBodyLimit;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use rss_api::auth::constant_time_eq;
use rss_core::error::{Result, RssError};
use serde_json::{json, Value};

use crate::McpServer;

/// Streamable HTTP configuration.
#[derive(Clone)]
pub struct McpHttpConfig {
    /// Bearer token required on every HTTP MCP request.
    pub auth_token: String,
    /// Maximum concurrent active sessions kept in memory.
    pub max_sessions: usize,
    /// Session lifetime in seconds.
    pub session_ttl_seconds: u64,
    /// Requests allowed per minute for the configured token.
    pub max_requests_per_minute: usize,
}

impl std::fmt::Debug for McpHttpConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpHttpConfig")
            .field("auth_token", &"<redacted>")
            .field("max_sessions", &self.max_sessions)
            .field("session_ttl_seconds", &self.session_ttl_seconds)
            .field("max_requests_per_minute", &self.max_requests_per_minute)
            .finish()
    }
}

impl Default for McpHttpConfig {
    fn default() -> Self {
        Self {
            auth_token: String::new(),
            max_sessions: 1024,
            session_ttl_seconds: 3600,
            max_requests_per_minute: 240,
        }
    }
}

#[derive(Clone)]
struct HttpState {
    server: McpServer,
    config: Arc<McpHttpConfig>,
    sessions: Arc<Mutex<HashMap<String, Instant>>>,
    rate: Arc<Mutex<(u64, u32)>>,
}

fn json_error(status: StatusCode, message: &str) -> Response {
    let mut response = (status, Json(json!({ "error": message }))).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, max-age=0"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if status == StatusCode::UNAUTHORIZED {
        headers.insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    }
    response
}

fn authorize(state: &HttpState, headers: &HeaderMap) -> std::result::Result<(), Response> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|text| {
            let (scheme, token) = text.split_once(' ')?;
            if scheme.eq_ignore_ascii_case("bearer") {
                Some(token)
            } else {
                None
            }
        })
        .filter(|token| {
            !token.is_empty() && token.len() <= 512 && token.chars().all(|c| c.is_ascii_graphic())
        })
        .ok_or_else(|| json_error(StatusCode::UNAUTHORIZED, "missing or invalid bearer token"))?;
    if !constant_time_eq(token.as_bytes(), state.config.auth_token.as_bytes()) {
        return Err(json_error(
            StatusCode::UNAUTHORIZED,
            "missing or invalid bearer token",
        ));
    }
    if state.config.max_requests_per_minute == 0 {
        return Err(json_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded",
        ));
    }
    let minute = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() / 60)
        .unwrap_or(0);
    let mut rate = state
        .rate
        .lock()
        .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))?;
    if rate.0 != minute {
        *rate = (minute, 0);
    }
    if rate.1 as usize >= state.config.max_requests_per_minute {
        return Err(json_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded",
        ));
    }
    rate.1 += 1;
    Ok(())
}

fn cleanup_sessions(state: &HttpState) {
    let Ok(mut sessions) = state.sessions.lock() else {
        return;
    };
    sessions.retain(|_, created| created.elapsed().as_secs() < state.config.session_ttl_seconds);
    if sessions.len() > state.config.max_sessions {
        // Drop oldest entries deterministically until within the cap.
        let mut entries: Vec<(String, Instant)> = sessions
            .iter()
            .map(|(id, created)| (id.clone(), *created))
            .collect();
        entries.sort_by_key(|(_, created)| *created);
        let remove = sessions.len().saturating_sub(state.config.max_sessions);
        for (id, _) in entries.into_iter().take(remove) {
            sessions.remove(&id);
        }
    }
}

async fn mcp_post(
    axum::extract::State(state): axum::extract::State<HttpState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(response) = authorize(&state, &headers) {
        return response;
    }
    let message: Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            return (
                StatusCode::OK,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": "parse error" }
                })),
            )
                .into_response();
        }
    };
    let Some(object) = message.as_object() else {
        return (
            StatusCode::OK,
            Json(json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": { "code": -32600, "message": "invalid request" }
            })),
        )
            .into_response();
    };
    let method = object.get("method").and_then(Value::as_str).unwrap_or("");
    let session_header = headers
        .get("mcp-session-id")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| {
            !value.is_empty()
                && value.len() <= 128
                && value
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        })
        .map(str::to_string);

    if method == "initialize" {
        cleanup_sessions(&state);
        let session_id = uuid::Uuid::new_v4().simple().to_string();
        {
            let Ok(mut sessions) = state.sessions.lock() else {
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
            };
            if sessions.len() >= state.config.max_sessions {
                return json_error(StatusCode::TOO_MANY_REQUESTS, "session limit exceeded");
            }
            sessions.insert(session_id.clone(), Instant::now());
        }
        let Some(response) = state.server.handle_message(message).await else {
            return StatusCode::ACCEPTED.into_response();
        };
        let mut result = (StatusCode::OK, Json(response)).into_response();
        if let Ok(value) = HeaderValue::from_str(&session_id) {
            result.headers_mut().insert("mcp-session-id", value);
        }
        result.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store, max-age=0"),
        );
        return result;
    }

    let Some(session_id) = session_header else {
        return json_error(StatusCode::BAD_REQUEST, "missing Mcp-Session-Id header");
    };
    {
        let Ok(sessions) = state.sessions.lock() else {
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        };
        let Some(created) = sessions.get(&session_id) else {
            return json_error(StatusCode::BAD_REQUEST, "invalid Mcp-Session-Id header");
        };
        if created.elapsed().as_secs() >= state.config.session_ttl_seconds {
            return json_error(StatusCode::BAD_REQUEST, "expired Mcp-Session-Id header");
        }
    }

    match state.server.handle_message(message).await {
        None => StatusCode::ACCEPTED.into_response(),
        Some(response) => {
            let mut result = (StatusCode::OK, Json(response)).into_response();
            result.headers_mut().insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("no-store, max-age=0"),
            );
            result
        }
    }
}

async fn mcp_delete(
    axum::extract::State(state): axum::extract::State<HttpState>,
    headers: HeaderMap,
) -> Response {
    if let Err(response) = authorize(&state, &headers) {
        return response;
    }
    let Some(session_id) = headers
        .get("mcp-session-id")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty() && value.len() <= 128)
    else {
        return json_error(StatusCode::BAD_REQUEST, "missing Mcp-Session-Id header");
    };
    let Ok(mut sessions) = state.sessions.lock() else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
    };
    if sessions.remove(session_id).is_none() {
        return json_error(StatusCode::BAD_REQUEST, "invalid Mcp-Session-Id header");
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn mcp_get_get_method(
    axum::extract::State(state): axum::extract::State<HttpState>,
    headers: HeaderMap,
) -> Response {
    if let Err(response) = authorize(&state, &headers) {
        return response;
    }
    let mut response = (
        StatusCode::METHOD_NOT_ALLOWED,
        Json(json!({
            "error": "server-initiated SSE streams are not supported; use POST /mcp"
        })),
    )
        .into_response();
    response
        .headers_mut()
        .insert(header::ALLOW, HeaderValue::from_static("POST, DELETE"));
    response
}

/// Build the Streamable HTTP MCP router for `server`.
pub fn http_router(server: McpServer, config: McpHttpConfig) -> Router {
    let max_body = server.config().max_request_bytes;
    let state = HttpState {
        server,
        config: Arc::new(config),
        sessions: Arc::new(Mutex::new(HashMap::new())),
        rate: Arc::new(Mutex::new((0, 0))),
    };
    Router::new()
        .route(
            "/mcp",
            post(mcp_post).delete(mcp_delete).get(mcp_get_get_method),
        )
        .layer(DefaultBodyLimit::max(max_body))
        .with_state(state)
}

/// Serve the Streamable HTTP MCP router on a bound TCP listener.
pub async fn serve_http(
    listener: tokio::net::TcpListener,
    server: McpServer,
    config: McpHttpConfig,
) -> Result<()> {
    axum::serve(listener, http_router(server, config))
        .await
        .map_err(|error| RssError::Io(std::io::Error::other(error.to_string())))
}

/// Serve the Streamable HTTP MCP router over TLS.
pub async fn serve_http_tls(
    listener: tokio::net::TcpListener,
    server: McpServer,
    config: McpHttpConfig,
    cert_path: &Path,
    key_path: &Path,
) -> Result<()> {
    rss_api::serve_router_tls(listener, http_router(server, config), cert_path, key_path).await
}
