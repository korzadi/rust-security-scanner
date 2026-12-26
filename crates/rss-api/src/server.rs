//! HTTP server and JSON API for Rust Security Scanner (RSS).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use rss_core::clock::now_rfc3339;
use rss_core::error::RssError;
use rss_core::model::{FindingCategory, FindingStatus, ScanReport, Severity};
use rss_core::Redactor;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::auth::{bearer_token, cookie_value};
use crate::dns;
use crate::model::{
    decode_cursor, encode_cursor, AgentAuth, AgentEnrollment, AgentEnrollmentRequest,
    AgentFailRequest, AgentHeartbeat, AgentJob, AgentJobClaim, AgentSourceUploadRequest, ApiAgent,
    ApiEnvelope, ApiError, ApiErrorResponse, ApiMeta, ApiProject, ApiScanJob, ApiUser, AuditEvent,
    AuthInfo, CreateDomainRequest, CreateProjectRequest, CreateScanRequest, CreateTokenRequest,
    CreateUserRequest, FindingFilters, HealthInfo, IssuedTokenResponse, LoginRequest, Pagination,
    Role, UpdateFindingStatusRequest, UserAuth, API_SCHEMA_VERSION, API_SERVER_NAME, API_VERSION,
};
use crate::oidc::{self, OidcConfig};
use crate::store::{RetentionReport, Store};
use crate::ui;

#[derive(Debug, Clone)]
struct OidcPending {
    nonce: String,
    verifier: String,
    expires_at: Instant,
}

/// Runtime and quota configuration for the API server.
#[derive(Debug, Clone)]
pub struct ApiConfig {
    /// TCP address used by the standalone server entry point.
    pub bind_addr: SocketAddr,
    /// Maximum active projects per organization.
    pub max_projects: usize,
    /// Maximum active agents per project.
    pub max_agents: usize,
    /// Maximum active scans per project.
    pub max_active_scans: usize,
    /// Maximum findings accepted per uploaded report.
    pub max_findings_per_report: usize,
    /// Maximum serialized report size accepted by agent endpoints.
    pub max_report_bytes: usize,
    /// Maximum files accepted in an explicit source upload.
    pub max_source_upload_files: usize,
    /// Maximum total characters accepted in an explicit source upload.
    pub max_source_upload_chars: usize,
    /// Maximum HTTP request body size.
    pub max_body_bytes: usize,
    /// Default page size for list endpoints.
    pub default_page_limit: usize,
    /// Maximum page size accepted from clients.
    pub max_page_limit: usize,
    /// Requests allowed per authenticated principal per one-minute window.
    pub max_requests_per_minute: usize,
    /// Require URL scan hosts to be covered by a verified project domain.
    pub require_verified_domains: bool,
    /// Optional DNS resolver override for domain verification (tests/private DNS).
    pub dns_server: Option<SocketAddr>,
    /// Timeout for domain verification DNS queries.
    pub dns_timeout_seconds: u64,
    /// Interactive login session lifetime in seconds.
    pub session_ttl_seconds: u64,
    /// Mark session cookies `Secure` (enable behind HTTPS/reverse proxy).
    pub cookie_secure: bool,
    /// Login attempts allowed per email per minute.
    pub max_login_attempts_per_minute: usize,
    /// Optional OpenID Connect SSO provider.
    pub oidc: Option<OidcConfig>,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:8080"
                .parse()
                .expect("loopback bind address is valid"),
            max_projects: 100,
            max_agents: 50,
            max_active_scans: 20,
            max_findings_per_report: 5_000,
            max_report_bytes: 2_097_152,
            max_source_upload_files: 500,
            max_source_upload_chars: 1_500_000,
            max_body_bytes: 2_621_440,
            default_page_limit: 50,
            max_page_limit: 200,
            max_requests_per_minute: 240,
            require_verified_domains: true,
            dns_server: None,
            dns_timeout_seconds: 5,
            session_ttl_seconds: 43_200,
            cookie_secure: false,
            max_login_attempts_per_minute: 10,
            oidc: None,
        }
    }
}

/// Shared application state.
#[derive(Debug, Clone)]
pub struct AppState {
    /// SQLite persistence.
    pub store: Arc<Store>,
    /// Server and quota configuration.
    pub config: Arc<ApiConfig>,
    rate: Arc<RateLimiter>,
    oidc_states: Arc<Mutex<HashMap<String, OidcPending>>>,
    http: reqwest::Client,
}

impl AppState {
    /// Create application state from a store and configuration.
    pub fn new(store: Store, config: ApiConfig) -> Self {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(15))
            .connect_timeout(std::time::Duration::from_secs(5))
            .user_agent(concat!("RustSecurityScanner/", env!("CARGO_PKG_VERSION")))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            store: Arc::new(store),
            config: Arc::new(config),
            rate: Arc::new(RateLimiter::default()),
            oidc_states: Arc::new(Mutex::new(HashMap::new())),
            http,
        }
    }
}

/// Fixed-window per-principal rate limiter.
#[derive(Debug, Default)]
struct RateLimiter {
    windows: Mutex<HashMap<String, (u64, u32)>>,
}

impl RateLimiter {
    fn check(&self, key: &str, limit: usize) -> Result<(), AppError> {
        if limit == 0 {
            return Err(AppError::from_api(ApiError::LimitExceeded(
                "rate limit exceeded".into(),
            )));
        }
        let minute = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs() / 60)
            .unwrap_or(0);
        let mut windows = self.windows.lock().map_err(|_| AppError::internal())?;
        if windows.len() > 4096 {
            windows.retain(|_, (window, _)| *window == minute);
            if windows.len() > 4096 {
                windows.clear();
            }
        }
        let entry = windows.entry(key.to_string()).or_insert((minute, 0));
        if entry.0 != minute {
            *entry = (minute, 0);
        }
        if entry.1 as usize >= limit {
            return Err(AppError::from_api(ApiError::LimitExceeded(
                "rate limit exceeded".into(),
            )));
        }
        entry.1 += 1;
        Ok(())
    }
}

/// HTTP error wrapper with a stable JSON body.
#[derive(Debug)]
pub struct AppError {
    status: StatusCode,
    error: ApiError,
}

impl AppError {
    /// Build from an API error.
    pub fn from_api(error: ApiError) -> Self {
        let status =
            StatusCode::from_u16(error.status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        Self { status, error }
    }

    fn internal() -> Self {
        Self::from_api(ApiError::Internal("internal error".into()))
    }

    fn validation(message: impl Into<String>) -> Self {
        Self::from_api(ApiError::Validation(message.into()))
    }

    fn forbidden(message: impl Into<String>) -> Self {
        Self::from_api(ApiError::Forbidden(message.into()))
    }

    fn not_found() -> Self {
        Self::from_api(ApiError::NotFound)
    }

    fn conflict(message: impl Into<String>) -> Self {
        Self::from_api(ApiError::Conflict(message.into()))
    }

    fn unauthorized() -> Self {
        Self::from_api(ApiError::Auth)
    }

    fn limit(message: impl Into<String>) -> Self {
        Self::from_api(ApiError::LimitExceeded(message.into()))
    }
}

impl From<RssError> for AppError {
    fn from(error: RssError) -> Self {
        let api = match error {
            RssError::Config(message)
            | RssError::InvalidInput(message)
            | RssError::UnsafePath(message) => ApiError::Validation(message),
            RssError::LimitExceeded(message) => ApiError::LimitExceeded(message),
            RssError::NotFound(_) => ApiError::NotFound,
            RssError::Unauthorized(_) => ApiError::Auth,
            RssError::Forbidden(message) => ApiError::Forbidden(message),
            RssError::Conflict(message) => ApiError::Conflict(message),
            RssError::Cancelled
            | RssError::Timeout(_)
            | RssError::Network(_)
            | RssError::Storage(_)
            | RssError::Engine { .. }
            | RssError::Serialization(_)
            | RssError::Io(_)
            | RssError::Internal(_) => ApiError::Internal("internal error".into()),
        };
        Self::from_api(api)
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let is_auth = matches!(self.error, ApiError::Auth);
        let body = ApiErrorResponse { error: self.error };
        let mut response = (self.status, Json(body)).into_response();
        common_headers(&mut response);
        if is_auth {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        response
    }
}

fn common_headers(response: &mut Response) {
    let headers = response.headers_mut();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, max-age=0"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
}

fn envelope_response<T: Serialize>(
    status: StatusCode,
    data: T,
    pagination: Option<Pagination>,
) -> Response {
    let envelope = ApiEnvelope {
        schema_version: API_SCHEMA_VERSION.to_string(),
        data,
        pagination,
        issued_at: now_rfc3339(),
        meta: ApiMeta {
            api_version: API_VERSION.to_string(),
            server: API_SERVER_NAME.to_string(),
        },
    };
    let mut response = (status, Json(envelope)).into_response();
    common_headers(&mut response);
    response
}

fn ok_envelope<T: Serialize>(data: T, pagination: Option<Pagination>) -> Response {
    envelope_response(StatusCode::OK, data, pagination)
}

fn created_envelope<T: Serialize>(data: T) -> Response {
    envelope_response(StatusCode::CREATED, data, None)
}

fn parse_json<T: DeserializeOwned>(body: Result<Json<T>, JsonRejection>) -> Result<T, AppError> {
    match body {
        Ok(Json(value)) => Ok(value),
        Err(rejection) => {
            if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
                return Err(AppError::limit("request body too large"));
            }
            let message = Redactor::new().redact_text(&rejection.body_text());
            let message: String = message.chars().take(256).collect();
            Err(AppError::validation(format!(
                "invalid JSON body: {message}"
            )))
        }
    }
}

fn parse_query<T: DeserializeOwned>(
    query: Result<Query<T>, QueryRejection>,
) -> Result<T, AppError> {
    match query {
        Ok(Query(value)) => Ok(value),
        Err(rejection) => {
            let message = Redactor::new().redact_text(&rejection.body_text());
            let message: String = message.chars().take(256).collect();
            Err(AppError::validation(format!(
                "invalid query parameters: {message}"
            )))
        }
    }
}

struct Page {
    limit: usize,
    offset: usize,
}

fn parse_page(
    limit: Option<usize>,
    cursor: Option<&str>,
    config: &ApiConfig,
) -> Result<Page, AppError> {
    let limit = limit.unwrap_or(config.default_page_limit);
    if limit == 0 || limit > config.max_page_limit {
        return Err(AppError::validation(format!(
            "limit must be between 1 and {}",
            config.max_page_limit
        )));
    }
    let offset = match cursor {
        Some(cursor) => decode_cursor(cursor).map_err(AppError::from_api)?,
        None => 0,
    };
    Ok(Page { limit, offset })
}

fn pagination_for(page: &Page, has_more: bool) -> Option<Pagination> {
    Some(Pagination {
        cursor: if has_more {
            Some(encode_cursor(page.offset + page.limit))
        } else {
            None
        },
        has_more,
    })
}

async fn user_auth(state: &AppState, headers: &HeaderMap) -> Result<UserAuth, AppError> {
    let auth = if headers.contains_key(header::AUTHORIZATION) {
        let token = bearer_token(headers).map_err(AppError::from)?;
        state
            .store
            .authenticate_user(&token)
            .map_err(AppError::from)?
            .ok_or_else(AppError::unauthorized)?
    } else if let Some(session) = cookie_value(headers, SESSION_COOKIE) {
        state
            .store
            .authenticate_session(&session)
            .map_err(AppError::from)?
            .ok_or_else(AppError::unauthorized)?
    } else {
        return Err(AppError::unauthorized());
    };
    state.rate.check(
        &format!("user:{}", auth.token_id),
        state.config.max_requests_per_minute,
    )?;
    Ok(auth)
}

async fn agent_auth(state: &AppState, headers: &HeaderMap) -> Result<AgentAuth, AppError> {
    let token = bearer_token(headers).map_err(AppError::from)?;
    let auth = state
        .store
        .authenticate_agent(&token)
        .map_err(AppError::from)?
        .ok_or_else(AppError::unauthorized)?;
    state.rate.check(
        &format!("agent:{}", auth.agent_id),
        state.config.max_requests_per_minute,
    )?;
    Ok(auth)
}

fn require_owner(auth: &UserAuth) -> Result<(), AppError> {
    if auth.role != Role::Owner {
        return Err(AppError::forbidden("owner role required"));
    }
    Ok(())
}

fn check_project_scope(auth: &UserAuth, project_id: &str) -> Result<(), AppError> {
    if let Some(scope) = auth.project_id.as_deref() {
        if scope != project_id {
            return Err(AppError::forbidden("project is outside the token scope"));
        }
    }
    Ok(())
}

fn actor_for(auth: &UserAuth) -> String {
    match auth.kind {
        crate::model::AuthKind::Session => {
            format!("user:{}", auth.user_id.as_deref().unwrap_or(&auth.token_id))
        }
        crate::model::AuthKind::Token => format!("token:{}", auth.token_id),
    }
}

fn validate_target_url(raw: &str) -> Result<String, AppError> {
    if raw.chars().any(char::is_control) {
        return Err(AppError::validation(
            "target_url must not contain control characters",
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return Err(AppError::validation("target_url must be 1-2048 characters"));
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|_| AppError::validation("target_url must be a valid URL"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(AppError::validation("target_url must use http or https"));
    }
    if parsed.host_str().is_none() {
        return Err(AppError::validation("target_url must include a host"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(AppError::validation(
            "target_url must not contain embedded credentials",
        ));
    }
    if parsed.fragment().is_some() {
        return Err(AppError::validation(
            "target_url must not contain a fragment",
        ));
    }
    Ok(parsed
        .host_str()
        .unwrap_or_default()
        .trim_end_matches('.')
        .to_ascii_lowercase())
}

async fn health(State(state): State<AppState>) -> Response {
    let info = HealthInfo {
        status: "ok".to_string(),
        service: API_SERVER_NAME.to_string(),
        api_version: API_VERSION.to_string(),
        schema_version: API_SCHEMA_VERSION.to_string(),
        oidc_enabled: state.config.oidc.is_some(),
    };
    let mut response = Json(info).into_response();
    common_headers(&mut response);
    response
}

fn ui_asset(path: &str) -> Response {
    match ui::asset(path) {
        Some((content_type, body)) => {
            let mut response = body.into_response();
            common_headers(&mut response);
            let headers = response.headers_mut();
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_str(content_type)
                    .unwrap_or_else(|_| HeaderValue::from_static("text/plain; charset=utf-8")),
            );
            headers.insert(
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(
                    "default-src 'self'; script-src 'self'; style-src 'self'; \
                     connect-src 'self'; img-src 'self'; base-uri 'none'; \
                     form-action 'self'; frame-ancestors 'none'",
                ),
            );
            response
        }
        None => AppError::not_found().into_response(),
    }
}

async fn ui_index() -> Response {
    ui_asset("/")
}

async fn ui_app_js() -> Response {
    ui_asset("/ui/app.js")
}

async fn ui_style_css() -> Response {
    ui_asset("/ui/style.css")
}

async fn fallback_not_found() -> AppError {
    AppError::not_found()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PageQuery {
    limit: Option<usize>,
    cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProjectFilterQuery {
    project_id: Option<String>,
    limit: Option<usize>,
    cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FindingListQuery {
    scan_id: Option<String>,
    project_id: Option<String>,
    severity: Option<String>,
    category: Option<String>,
    status: Option<String>,
    limit: Option<usize>,
    cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReportQuery {
    format: Option<String>,
}

async fn list_projects(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<PageQuery>, QueryRejection>,
) -> Result<Response, AppError> {
    let auth = user_auth(&state, &headers).await?;
    let query = parse_query(query)?;
    let page = parse_page(query.limit, query.cursor.as_deref(), &state.config)?;
    let (projects, has_more) = state
        .store
        .list_projects(
            &auth.org_id,
            auth.project_id.as_deref(),
            page.limit,
            page.offset,
        )
        .map_err(AppError::from)?;
    Ok(ok_envelope(projects, pagination_for(&page, has_more)))
}

async fn create_project(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Json<CreateProjectRequest>, JsonRejection>,
) -> Result<Response, AppError> {
    let auth = user_auth(&state, &headers).await?;
    require_owner(&auth)?;
    if auth.project_id.is_some() {
        return Err(AppError::forbidden(
            "project-scoped tokens cannot create projects",
        ));
    }
    let body = parse_json(body)?;
    let project = state
        .store
        .create_project_limited(
            &auth.org_id,
            &body.name,
            body.description.as_deref(),
            state.config.max_projects,
        )
        .map_err(AppError::from)?;
    let actor = actor_for(&auth);
    state
        .store
        .audit(
            &auth.org_id,
            Some(&project.id),
            &actor,
            "project.create",
            Some(&project.id),
            "success",
        )
        .map_err(AppError::from)?;
    Ok(created_envelope(project))
}

async fn get_project(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
) -> Result<Response, AppError> {
    let auth = user_auth(&state, &headers).await?;
    let project = state
        .store
        .get_project(&auth.org_id, &project_id)
        .map_err(AppError::from)?
        .ok_or_else(AppError::not_found)?;
    check_project_scope(&auth, &project.id)?;
    Ok(ok_envelope(project, None))
}

async fn create_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Json<CreateTokenRequest>, JsonRejection>,
) -> Result<Response, AppError> {
    let auth = user_auth(&state, &headers).await?;
    require_owner(&auth)?;
    let body = parse_json(body)?;
    if let Some(scope) = auth.project_id.as_deref() {
        match body.project_id.as_deref() {
            Some(project_id) if project_id == scope => {}
            _ => {
                return Err(AppError::forbidden(
                    "project-scoped tokens may only create tokens for their own project",
                ))
            }
        }
        if body.role == Role::Owner {
            return Err(AppError::forbidden(
                "project-scoped tokens may only create member tokens",
            ));
        }
    }
    if let Some(project_id) = body.project_id.as_deref() {
        state
            .store
            .get_project(&auth.org_id, project_id)
            .map_err(AppError::from)?
            .ok_or_else(AppError::not_found)?;
    }
    if let Some(expires_at) = body.expires_at {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs() as i64)
            .unwrap_or(0);
        if expires_at <= now {
            return Err(AppError::validation(
                "expires_at must be in the future (Unix epoch seconds)",
            ));
        }
    }
    let issued = state
        .store
        .create_user_token(
            &auth.org_id,
            body.project_id.as_deref(),
            body.role,
            body.expires_at,
        )
        .map_err(AppError::from)?;
    let actor = actor_for(&auth);
    state
        .store
        .audit(
            &auth.org_id,
            body.project_id.as_deref(),
            &actor,
            "token.create",
            Some(&issued.token_id),
            "success",
        )
        .map_err(AppError::from)?;
    Ok(created_envelope(IssuedTokenResponse {
        token_id: issued.token_id,
        token: issued.token,
        project_id: body.project_id,
        role: body.role,
        expires_at: body.expires_at,
    }))
}

async fn revoke_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(token_id): Path<String>,
) -> Result<Response, AppError> {
    let auth = user_auth(&state, &headers).await?;
    require_owner(&auth)?;
    state
        .store
        .revoke_user_token(&auth.org_id, auth.project_id.as_deref(), &token_id)
        .map_err(AppError::from)?;
    let actor = actor_for(&auth);
    state
        .store
        .audit(
            &auth.org_id,
            auth.project_id.as_deref(),
            &actor,
            "token.revoke",
            Some(&token_id),
            "success",
        )
        .map_err(AppError::from)?;
    Ok(ok_envelope(
        json!({ "token_id": token_id, "revoked": true }),
        None,
    ))
}

async fn create_scan(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Json<CreateScanRequest>, JsonRejection>,
) -> Result<Response, AppError> {
    let auth = user_auth(&state, &headers).await?;
    let body = parse_json(body)?;
    if !body.authorized {
        return Err(AppError::forbidden(
            "explicit authorization acknowledgement is required to create a scan",
        ));
    }
    state
        .store
        .get_project(&auth.org_id, &body.project_id)
        .map_err(AppError::from)?
        .ok_or_else(AppError::not_found)?;
    check_project_scope(&auth, &body.project_id)?;
    let target_host = validate_target_url(&body.target_url)?;
    if state.config.require_verified_domains
        && !state
            .store
            .host_is_verified(&auth.org_id, &body.project_id, &target_host)
            .map_err(AppError::from)?
    {
        return Err(AppError::forbidden(
            "target domain is not verified for this project",
        ));
    }
    let actor = actor_for(&auth);
    let scan = state
        .store
        .create_scan(
            &auth.org_id,
            &body.project_id,
            body.target_url.trim(),
            &body.options,
            &actor,
            state.config.max_active_scans,
        )
        .map_err(AppError::from)?;
    state
        .store
        .audit(
            &auth.org_id,
            Some(&body.project_id),
            &actor,
            "scan.create",
            Some(&scan.id),
            "success",
        )
        .map_err(AppError::from)?;
    Ok(created_envelope(scan))
}

async fn list_scans(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ProjectFilterQuery>, QueryRejection>,
) -> Result<Response, AppError> {
    let auth = user_auth(&state, &headers).await?;
    let query = parse_query(query)?;
    if let Some(project_id) = query.project_id.as_deref() {
        check_project_scope(&auth, project_id)?;
    }
    let page = parse_page(query.limit, query.cursor.as_deref(), &state.config)?;
    let (scans, has_more) = state
        .store
        .list_scans(
            &auth.org_id,
            auth.project_id.as_deref(),
            query.project_id.as_deref(),
            page.limit,
            page.offset,
        )
        .map_err(AppError::from)?;
    Ok(ok_envelope(scans, pagination_for(&page, has_more)))
}

fn load_scan_scoped(
    state: &AppState,
    auth: &UserAuth,
    scan_id: &str,
) -> Result<ApiScanJob, AppError> {
    let scan = state
        .store
        .get_scan(&auth.org_id, scan_id)
        .map_err(AppError::from)?
        .ok_or_else(AppError::not_found)?;
    check_project_scope(auth, &scan.project_id)?;
    Ok(scan)
}

async fn get_scan(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(scan_id): Path<String>,
) -> Result<Response, AppError> {
    let auth = user_auth(&state, &headers).await?;
    let scan = load_scan_scoped(&state, &auth, &scan_id)?;
    Ok(ok_envelope(scan, None))
}

async fn cancel_scan(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(scan_id): Path<String>,
) -> Result<Response, AppError> {
    let auth = user_auth(&state, &headers).await?;
    let scan = load_scan_scoped(&state, &auth, &scan_id)?;
    let cancelled = state
        .store
        .cancel_scan(&auth.org_id, &scan_id)
        .map_err(AppError::from)?;
    let actor = actor_for(&auth);
    state
        .store
        .audit(
            &auth.org_id,
            Some(&scan.project_id),
            &actor,
            "scan.cancel",
            Some(&scan_id),
            "success",
        )
        .map_err(AppError::from)?;
    Ok(ok_envelope(cancelled, None))
}

async fn scan_findings(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(scan_id): Path<String>,
    query: Result<Query<PageQuery>, QueryRejection>,
) -> Result<Response, AppError> {
    let auth = user_auth(&state, &headers).await?;
    let _scan = load_scan_scoped(&state, &auth, &scan_id)?;
    let query = parse_query(query)?;
    let page = parse_page(query.limit, query.cursor.as_deref(), &state.config)?;
    let filters = FindingFilters {
        scan_id: Some(scan_id),
        project_id: None,
        severity: None,
        category: None,
        status: None,
    };
    let (findings, has_more) = state
        .store
        .list_findings(
            &auth.org_id,
            auth.project_id.as_deref(),
            &filters,
            page.limit,
            page.offset,
        )
        .map_err(AppError::from)?;
    Ok(ok_envelope(findings, pagination_for(&page, has_more)))
}

async fn scan_report(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(scan_id): Path<String>,
    query: Result<Query<ReportQuery>, QueryRejection>,
) -> Result<Response, AppError> {
    let auth = user_auth(&state, &headers).await?;
    let scan = load_scan_scoped(&state, &auth, &scan_id)?;
    let query = parse_query(query)?;
    let format = query
        .format
        .as_deref()
        .unwrap_or("json")
        .trim()
        .to_ascii_lowercase();
    let report = state
        .store
        .get_scan_report(&auth.org_id, auth.project_id.as_deref(), &scan_id)
        .map_err(AppError::from)?;
    let Some(report) = report else {
        if scan.status.is_terminal() {
            return Err(AppError::not_found());
        }
        return Err(AppError::conflict("scan has not completed yet"));
    };
    match format.as_str() {
        "json" => Ok(ok_envelope(report, None)),
        "sarif" => {
            let sarif = rss_report::render_sarif(&report);
            let value = serde_json::to_value(sarif).map_err(|_| AppError::internal())?;
            Ok(ok_envelope(value, None))
        }
        "html" => {
            let html = rss_report::html::render(&report);
            let mut response = html.into_response();
            common_headers(&mut response);
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            );
            Ok(response)
        }
        _ => Err(AppError::validation(
            "report format must be json, sarif or html",
        )),
    }
}

async fn list_findings(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<FindingListQuery>, QueryRejection>,
) -> Result<Response, AppError> {
    let auth = user_auth(&state, &headers).await?;
    let query = parse_query(query)?;
    if let Some(project_id) = query.project_id.as_deref() {
        check_project_scope(&auth, project_id)?;
    }
    let page = parse_page(query.limit, query.cursor.as_deref(), &state.config)?;
    let severity = match query.severity.as_deref() {
        Some(value) => Some(
            value
                .parse::<Severity>()
                .map_err(|_| AppError::validation("severity filter is invalid"))?,
        ),
        None => None,
    };
    let category = match query.category.as_deref() {
        Some(value) => Some(
            value
                .parse::<FindingCategory>()
                .map_err(|_| AppError::validation("category filter is invalid"))?,
        ),
        None => None,
    };
    let status = match query.status.as_deref() {
        Some(value) => Some(
            value
                .parse::<FindingStatus>()
                .map_err(|_| AppError::validation("status filter is invalid"))?,
        ),
        None => None,
    };
    let filters = FindingFilters {
        scan_id: query.scan_id,
        project_id: query.project_id,
        severity,
        category,
        status,
    };
    let (findings, has_more) = state
        .store
        .list_findings(
            &auth.org_id,
            auth.project_id.as_deref(),
            &filters,
            page.limit,
            page.offset,
        )
        .map_err(AppError::from)?;
    Ok(ok_envelope(findings, pagination_for(&page, has_more)))
}

async fn get_finding(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(finding_id): Path<String>,
) -> Result<Response, AppError> {
    let auth = user_auth(&state, &headers).await?;
    let finding = state
        .store
        .get_finding(&auth.org_id, auth.project_id.as_deref(), &finding_id)
        .map_err(AppError::from)?
        .ok_or_else(AppError::not_found)?;
    Ok(ok_envelope(finding, None))
}

async fn update_finding_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(finding_id): Path<String>,
    body: Result<Json<UpdateFindingStatusRequest>, JsonRejection>,
) -> Result<Response, AppError> {
    let auth = user_auth(&state, &headers).await?;
    let body = parse_json(body)?;
    let updated = state
        .store
        .update_finding_status(
            &auth.org_id,
            auth.project_id.as_deref(),
            &finding_id,
            body.status,
        )
        .map_err(AppError::from)?;
    let actor = actor_for(&auth);
    state
        .store
        .audit(
            &auth.org_id,
            Some(&updated.project_id),
            &actor,
            "finding.update_status",
            Some(&finding_id),
            "success",
        )
        .map_err(AppError::from)?;
    Ok(ok_envelope(updated, None))
}

async fn list_audit(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<PageQuery>, QueryRejection>,
) -> Result<Response, AppError> {
    let auth = user_auth(&state, &headers).await?;
    require_owner(&auth)?;
    let query = parse_query(query)?;
    let page = parse_page(query.limit, query.cursor.as_deref(), &state.config)?;
    let (events, has_more): (Vec<AuditEvent>, bool) = state
        .store
        .list_audit(
            &auth.org_id,
            auth.project_id.as_deref(),
            page.limit,
            page.offset,
        )
        .map_err(AppError::from)?;
    Ok(ok_envelope(events, pagination_for(&page, has_more)))
}

async fn enroll_agent(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Json<AgentEnrollmentRequest>, JsonRejection>,
) -> Result<Response, AppError> {
    let auth = user_auth(&state, &headers).await?;
    require_owner(&auth)?;
    let body = parse_json(body)?;
    state
        .store
        .get_project(&auth.org_id, &body.project_id)
        .map_err(AppError::from)?
        .ok_or_else(AppError::not_found)?;
    check_project_scope(&auth, &body.project_id)?;
    let (agent, token) = state
        .store
        .create_agent_limited(
            &auth.org_id,
            &body.project_id,
            &body.name,
            state.config.max_agents,
        )
        .map_err(AppError::from)?;
    let actor = actor_for(&auth);
    state
        .store
        .audit(
            &auth.org_id,
            Some(&body.project_id),
            &actor,
            "agent.enroll",
            Some(&agent.id),
            "success",
        )
        .map_err(AppError::from)?;
    Ok(created_envelope(AgentEnrollment {
        agent_id: agent.id,
        project_id: body.project_id,
        token,
    }))
}

async fn list_agents(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ProjectFilterQuery>, QueryRejection>,
) -> Result<Response, AppError> {
    let auth = user_auth(&state, &headers).await?;
    let query = parse_query(query)?;
    if let Some(project_id) = query.project_id.as_deref() {
        check_project_scope(&auth, project_id)?;
    }
    let page = parse_page(query.limit, query.cursor.as_deref(), &state.config)?;
    let agents = state
        .store
        .list_agents(
            &auth.org_id,
            auth.project_id.as_deref(),
            query.project_id.as_deref(),
        )
        .map_err(AppError::from)?;
    let total = agents.len();
    let slice: Vec<ApiAgent> = agents
        .into_iter()
        .skip(page.offset)
        .take(page.limit)
        .collect();
    let has_more = page.offset + slice.len() < total;
    Ok(ok_envelope(slice, pagination_for(&page, has_more)))
}

fn load_agent_scoped(
    state: &AppState,
    auth: &UserAuth,
    agent_id: &str,
) -> Result<ApiAgent, AppError> {
    let agent = state
        .store
        .get_agent(&auth.org_id, agent_id)
        .map_err(AppError::from)?
        .ok_or_else(AppError::not_found)?;
    check_project_scope(auth, &agent.project_id)?;
    Ok(agent)
}

async fn get_agent(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
) -> Result<Response, AppError> {
    let auth = user_auth(&state, &headers).await?;
    let agent = load_agent_scoped(&state, &auth, &agent_id)?;
    Ok(ok_envelope(agent, None))
}

async fn revoke_agent(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
) -> Result<Response, AppError> {
    let auth = user_auth(&state, &headers).await?;
    require_owner(&auth)?;
    let agent = load_agent_scoped(&state, &auth, &agent_id)?;
    let revoked = state
        .store
        .revoke_agent(&auth.org_id, &agent_id)
        .map_err(AppError::from)?;
    let actor = actor_for(&auth);
    state
        .store
        .audit(
            &auth.org_id,
            Some(&agent.project_id),
            &actor,
            "agent.revoke",
            Some(&agent_id),
            "success",
        )
        .map_err(AppError::from)?;
    Ok(ok_envelope(revoked, None))
}

async fn agent_heartbeat(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let auth = agent_auth(&state, &headers).await?;
    let server_time = state.store.touch_agent(&auth).map_err(AppError::from)?;
    Ok(ok_envelope(
        AgentHeartbeat {
            agent_id: auth.agent_id,
            project_id: auth.project_id,
            active: true,
            server_time,
        },
        None,
    ))
}

async fn agent_claim(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let auth = agent_auth(&state, &headers).await?;
    let claimed = state.store.claim_job(&auth).map_err(AppError::from)?;
    let job = match claimed {
        Some((scan, target_url)) => {
            state
                .store
                .audit(
                    &auth.org_id,
                    Some(&auth.project_id),
                    &format!("agent:{}", auth.agent_id),
                    "agent.claim",
                    Some(&scan.id),
                    "success",
                )
                .map_err(AppError::from)?;
            Some(AgentJob { scan, target_url })
        }
        None => None,
    };
    Ok(ok_envelope(AgentJobClaim { job }, None))
}

async fn agent_submit_report(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(scan_id): Path<String>,
    body: Result<Json<ScanReport>, JsonRejection>,
) -> Result<Response, AppError> {
    let auth = agent_auth(&state, &headers).await?;
    let report = parse_json(body)?;
    let job = state
        .store
        .submit_report(
            &auth,
            &scan_id,
            report,
            state.config.max_findings_per_report,
            state.config.max_report_bytes,
        )
        .map_err(AppError::from)?;
    state
        .store
        .audit(
            &auth.org_id,
            Some(&auth.project_id),
            &format!("agent:{}", auth.agent_id),
            "agent.report",
            Some(&scan_id),
            "success",
        )
        .map_err(AppError::from)?;
    Ok(ok_envelope(job, None))
}

async fn agent_fail_scan(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(scan_id): Path<String>,
    body: Result<Json<AgentFailRequest>, JsonRejection>,
) -> Result<Response, AppError> {
    let auth = agent_auth(&state, &headers).await?;
    let body = parse_json(body)?;
    let job = state
        .store
        .fail_scan(&auth, &scan_id, &body.error)
        .map_err(AppError::from)?;
    state
        .store
        .audit(
            &auth.org_id,
            Some(&auth.project_id),
            &format!("agent:{}", auth.agent_id),
            "agent.fail",
            Some(&scan_id),
            "success",
        )
        .map_err(AppError::from)?;
    Ok(ok_envelope(job, None))
}

async fn agent_upload_source(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(scan_id): Path<String>,
    body: Result<Json<AgentSourceUploadRequest>, JsonRejection>,
) -> Result<Response, AppError> {
    let auth = agent_auth(&state, &headers).await?;
    let body = parse_json(body)?;
    if !body.explicit_opt_in {
        return Err(AppError::forbidden(
            "explicit source upload opt-in is required",
        ));
    }
    let upload = state
        .store
        .store_agent_source(
            &auth,
            &scan_id,
            &body.files,
            state.config.max_source_upload_files,
            state.config.max_source_upload_chars,
        )
        .map_err(AppError::from)?;
    state
        .store
        .audit(
            &auth.org_id,
            Some(&auth.project_id),
            &format!("agent:{}", auth.agent_id),
            "agent.source_upload",
            Some(&scan_id),
            "explicit_opt_in",
        )
        .map_err(AppError::from)?;
    Ok(created_envelope(upload))
}

async fn agent_import_report(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Json<ScanReport>, JsonRejection>,
) -> Result<Response, AppError> {
    let auth = agent_auth(&state, &headers).await?;
    let report = parse_json(body)?;
    let scan_id = report.scan_id.clone();
    let job = state
        .store
        .import_scan_report(
            &auth,
            report,
            state.config.max_findings_per_report,
            state.config.max_report_bytes,
        )
        .map_err(AppError::from)?;
    state
        .store
        .audit(
            &auth.org_id,
            Some(&auth.project_id),
            &format!("agent:{}", auth.agent_id),
            "agent.import",
            Some(&scan_id),
            "success",
        )
        .map_err(AppError::from)?;
    Ok(created_envelope(job))
}

async fn agent_revoke_self(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let auth = agent_auth(&state, &headers).await?;
    state
        .store
        .revoke_agent_self(&auth.agent_id)
        .map_err(AppError::from)?;
    state
        .store
        .audit(
            &auth.org_id,
            Some(&auth.project_id),
            &format!("agent:{}", auth.agent_id),
            "agent.revoke_self",
            Some(&auth.agent_id),
            "success",
        )
        .map_err(AppError::from)?;
    Ok(ok_envelope(
        json!({ "agent_id": auth.agent_id, "revoked": true }),
        None,
    ))
}

const SESSION_COOKIE: &str = "rss_session";

fn attach_cookie(mut response: Response, cookie: &str) -> Response {
    if let Ok(value) = HeaderValue::from_str(cookie) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    response
}

fn session_cookie(token: &str, max_age: u64, secure: bool) -> String {
    let secure_flag = if secure { "; Secure" } else { "" };
    format!(
        "{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure_flag}"
    )
}

fn clear_session_cookie(secure: bool) -> String {
    let secure_flag = if secure { "; Secure" } else { "" };
    format!("{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{secure_flag}")
}

fn retention_cutoff(days: u32) -> Result<String, AppError> {
    crate::store::retention_cutoff_rfc3339(days)
        .map_err(|_| AppError::validation("retention_days must be between 1 and 3650"))
}

async fn auth_login(
    State(state): State<AppState>,
    body: Result<Json<LoginRequest>, JsonRejection>,
) -> Result<Response, AppError> {
    let body = parse_json(body)?;
    let email_key: String = body
        .email
        .trim()
        .to_ascii_lowercase()
        .chars()
        .take(254)
        .collect();
    state.rate.check(
        &format!("login:{email_key}"),
        state.config.max_login_attempts_per_minute,
    )?;
    let session = state
        .store
        .create_login_session(
            &body.email,
            &body.password,
            state.config.session_ttl_seconds,
        )
        .map_err(AppError::from)?
        .ok_or_else(AppError::unauthorized)?;
    state
        .store
        .audit(
            &session.auth.org_id,
            session.auth.project_id.as_deref(),
            &format!(
                "user:{}",
                session.auth.user_id.as_deref().unwrap_or("unknown")
            ),
            "auth.login",
            session.auth.user_id.as_deref(),
            "success",
        )
        .map_err(AppError::from)?;
    let max_age = state.config.session_ttl_seconds.clamp(60, 31_536_000);
    let cookie = session_cookie(&session.token, max_age, state.config.cookie_secure);
    let response = ok_envelope(
        json!({
            "auth": AuthInfo::from(&session.auth),
            "expires_at": session.expires_at,
        }),
        None,
    );
    Ok(attach_cookie(response, &cookie))
}

async fn auth_logout(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    if let Some(token) = cookie_value(&headers, SESSION_COOKIE) {
        state.store.revoke_session(&token).map_err(AppError::from)?;
    }
    let response = ok_envelope(json!({ "logged_out": true }), None);
    Ok(attach_cookie(
        response,
        &clear_session_cookie(state.config.cookie_secure),
    ))
}

async fn auth_me(State(state): State<AppState>, headers: HeaderMap) -> Result<Response, AppError> {
    let auth = user_auth(&state, &headers).await?;
    Ok(ok_envelope(AuthInfo::from(&auth), None))
}

async fn create_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Json<CreateUserRequest>, JsonRejection>,
) -> Result<Response, AppError> {
    let auth = user_auth(&state, &headers).await?;
    require_owner(&auth)?;
    let body = parse_json(body)?;
    if let Some(scope) = auth.project_id.as_deref() {
        if body.project_id.as_deref() != Some(scope) {
            return Err(AppError::forbidden(
                "project-scoped tokens may only create users in their own project",
            ));
        }
        if body.role == Role::Owner {
            return Err(AppError::forbidden(
                "project-scoped tokens may only create member users",
            ));
        }
    }
    if let Some(project_id) = body.project_id.as_deref() {
        state
            .store
            .get_project(&auth.org_id, project_id)
            .map_err(AppError::from)?
            .ok_or_else(AppError::not_found)?;
        check_project_scope(&auth, project_id)?;
    }
    let user = state
        .store
        .create_user(
            &auth.org_id,
            &body.email,
            Some(&body.password),
            body.role,
            body.project_id.as_deref(),
        )
        .map_err(AppError::from)?;
    let actor = actor_for(&auth);
    state
        .store
        .audit(
            &auth.org_id,
            user.project_id.as_deref(),
            &actor,
            "user.create",
            Some(&user.id),
            "success",
        )
        .map_err(AppError::from)?;
    Ok(created_envelope(user))
}

async fn list_users(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<PageQuery>, QueryRejection>,
) -> Result<Response, AppError> {
    let auth = user_auth(&state, &headers).await?;
    require_owner(&auth)?;
    let query = parse_query(query)?;
    let page = parse_page(query.limit, query.cursor.as_deref(), &state.config)?;
    let users = state
        .store
        .list_users(&auth.org_id)
        .map_err(AppError::from)?;
    let users: Vec<ApiUser> = users
        .into_iter()
        .filter(|user| {
            auth.project_id
                .as_deref()
                .is_none_or(|scope| user.project_id.as_deref() == Some(scope))
        })
        .collect();
    let total = users.len();
    let slice: Vec<ApiUser> = users
        .into_iter()
        .skip(page.offset)
        .take(page.limit)
        .collect();
    let has_more = page.offset + slice.len() < total;
    Ok(ok_envelope(slice, pagination_for(&page, has_more)))
}

async fn disable_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> Result<Response, AppError> {
    let auth = user_auth(&state, &headers).await?;
    require_owner(&auth)?;
    if auth.user_id.as_deref() == Some(user_id.as_str()) {
        return Err(AppError::forbidden(
            "an interactive session cannot disable its own user",
        ));
    }
    let target = state
        .store
        .get_user(&auth.org_id, &user_id)
        .map_err(AppError::from)?
        .ok_or_else(AppError::not_found)?;
    if let Some(scope) = auth.project_id.as_deref() {
        if target.project_id.as_deref() != Some(scope) {
            return Err(AppError::not_found());
        }
    }
    let user = state
        .store
        .disable_user(&auth.org_id, &user_id)
        .map_err(AppError::from)?;
    let actor = actor_for(&auth);
    state
        .store
        .audit(
            &auth.org_id,
            user.project_id.as_deref(),
            &actor,
            "user.disable",
            Some(&user_id),
            "success",
        )
        .map_err(AppError::from)?;
    Ok(ok_envelope(user, None))
}

async fn oidc_start(State(state): State<AppState>) -> Result<Response, AppError> {
    let config = state
        .config
        .oidc
        .as_ref()
        .ok_or_else(|| AppError::from_api(ApiError::NotFound))?;
    let discovery = oidc::discover(&state.http, config)
        .await
        .map_err(AppError::from)?;
    let state_token = oidc::random_token();
    let nonce = oidc::random_token();
    let (verifier, challenge) = oidc::generate_pkce();
    {
        let mut states = state.oidc_states.lock().map_err(|_| AppError::internal())?;
        let now = Instant::now();
        states.retain(|_, pending| pending.expires_at > now);
        if states.len() >= 1024 {
            return Err(AppError::limit("too many pending OIDC login attempts"));
        }
        states.insert(
            state_token.clone(),
            OidcPending {
                nonce: nonce.clone(),
                verifier,
                expires_at: now + std::time::Duration::from_secs(600),
            },
        );
    }
    let url = oidc::authorization_url(&discovery, config, &state_token, &nonce, &challenge)
        .map_err(AppError::from)?;
    let location = HeaderValue::from_str(url.as_str()).map_err(|_| AppError::internal())?;
    let mut response = StatusCode::FOUND.into_response();
    response.headers_mut().insert(header::LOCATION, location);
    common_headers(&mut response);
    Ok(response)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OidcCallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

async fn oidc_callback(
    State(state): State<AppState>,
    query: Result<Query<OidcCallbackQuery>, QueryRejection>,
) -> Result<Response, AppError> {
    let config = state
        .config
        .oidc
        .as_ref()
        .ok_or_else(|| AppError::from_api(ApiError::NotFound))?;
    let query = parse_query(query)?;
    if query.error.is_some() {
        return Err(AppError::from_api(ApiError::Validation(
            "OIDC provider denied the login request".into(),
        )));
    }
    let state_token = query
        .state
        .as_deref()
        .filter(|value| !value.is_empty() && value.len() <= 128)
        .ok_or_else(|| AppError::validation("missing OIDC state"))?;
    let code = query
        .code
        .as_deref()
        .filter(|value| !value.is_empty() && value.len() <= 4096)
        .ok_or_else(|| AppError::validation("missing OIDC authorization code"))?;
    let pending = {
        let mut states = state.oidc_states.lock().map_err(|_| AppError::internal())?;
        states.remove(state_token)
    };
    let Some(pending) = pending else {
        return Err(AppError::validation("invalid or expired OIDC state"));
    };
    if pending.expires_at <= Instant::now() {
        return Err(AppError::validation("expired OIDC state"));
    }
    let discovery = oidc::discover(&state.http, config)
        .await
        .map_err(AppError::from)?;
    let identity = oidc::exchange_code(
        &state.http,
        config,
        &discovery,
        code,
        &pending.verifier,
        &pending.nonce,
    )
    .await
    .map_err(|error| match error {
        RssError::Unauthorized(_) => AppError::from_api(ApiError::Auth),
        other => AppError::from(other),
    })?;
    let email_domain = identity
        .email
        .rsplit_once('@')
        .map(|(_, domain)| domain.to_ascii_lowercase())
        .unwrap_or_default();
    if !config.allowed_email_domains.is_empty()
        && !config.allowed_email_domains.iter().any(|domain| {
            domain
                .trim()
                .trim_start_matches('@')
                .eq_ignore_ascii_case(&email_domain)
        })
    {
        return Err(AppError::forbidden(
            "this email domain is not allowed for SSO login",
        ));
    }
    let user = if let Some(user) = state
        .store
        .find_oidc_user(&identity.issuer, &identity.subject)
        .map_err(AppError::from)?
    {
        Some(user)
    } else if let Some(user) = state
        .store
        .find_user_by_email(&identity.email)
        .map_err(AppError::from)?
    {
        state
            .store
            .link_oidc_identity(&user.id, &identity.issuer, &identity.subject)
            .map_err(AppError::from)?;
        Some(user)
    } else if config.auto_provision {
        let org_id = state
            .store
            .first_organization_id()
            .map_err(AppError::from)?
            .ok_or_else(AppError::internal)?;
        let user = state
            .store
            .create_user(&org_id, &identity.email, None, config.default_role, None)
            .map_err(AppError::from)?;
        state
            .store
            .link_oidc_identity(&user.id, &identity.issuer, &identity.subject)
            .map_err(AppError::from)?;
        Some(user)
    } else {
        None
    };
    let user = user.ok_or_else(|| {
        AppError::forbidden("no RSS account is provisioned for this SSO identity")
    })?;
    if !user.active {
        return Err(AppError::forbidden("user account is disabled"));
    }
    let org_id = state
        .store
        .user_org_id(&user.id)
        .map_err(AppError::from)?
        .ok_or_else(AppError::internal)?;
    let session = state
        .store
        .create_session_for_user(&org_id, &user.id, state.config.session_ttl_seconds)
        .map_err(AppError::from)?
        .ok_or_else(|| AppError::forbidden("user account is disabled"))?;
    state
        .store
        .audit(
            &org_id,
            user.project_id.as_deref(),
            &format!("user:{}", user.id),
            "auth.oidc_login",
            Some(&user.id),
            "success",
        )
        .map_err(AppError::from)?;
    let max_age = state.config.session_ttl_seconds.clamp(60, 31_536_000);
    let cookie = session_cookie(&session.token, max_age, state.config.cookie_secure);
    let mut response = StatusCode::SEE_OTHER.into_response();
    response
        .headers_mut()
        .insert(header::LOCATION, HeaderValue::from_static("/ui"));
    common_headers(&mut response);
    Ok(attach_cookie(response, &cookie))
}

fn load_project_scoped(
    state: &AppState,
    auth: &UserAuth,
    project_id: &str,
) -> Result<ApiProject, AppError> {
    let project = state
        .store
        .get_project(&auth.org_id, project_id)
        .map_err(AppError::from)?
        .ok_or_else(AppError::not_found)?;
    check_project_scope(auth, &project.id)?;
    Ok(project)
}

async fn create_domain(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    body: Result<Json<CreateDomainRequest>, JsonRejection>,
) -> Result<Response, AppError> {
    let auth = user_auth(&state, &headers).await?;
    require_owner(&auth)?;
    let body = parse_json(body)?;
    let project = load_project_scoped(&state, &auth, &project_id)?;
    let domain = state
        .store
        .create_domain_challenge(&auth.org_id, &project.id, &body.domain)
        .map_err(AppError::from)?;
    let actor = actor_for(&auth);
    state
        .store
        .audit(
            &auth.org_id,
            Some(&project.id),
            &actor,
            "domain.challenge",
            Some(&domain.domain),
            "success",
        )
        .map_err(AppError::from)?;
    Ok(created_envelope(domain))
}

async fn list_domains(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
) -> Result<Response, AppError> {
    let auth = user_auth(&state, &headers).await?;
    let project = load_project_scoped(&state, &auth, &project_id)?;
    let domains = state
        .store
        .list_domains(&auth.org_id, &project.id)
        .map_err(AppError::from)?;
    Ok(ok_envelope(domains, None))
}

async fn verify_domain(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((project_id, domain_name)): Path<(String, String)>,
) -> Result<Response, AppError> {
    let auth = user_auth(&state, &headers).await?;
    require_owner(&auth)?;
    let project = load_project_scoped(&state, &auth, &project_id)?;
    let challenge = state
        .store
        .get_domain(&auth.org_id, &project.id, &domain_name)
        .map_err(AppError::from)?
        .ok_or_else(AppError::not_found)?;
    if challenge.verified {
        return Ok(ok_envelope(challenge, None));
    }
    let records = dns::resolve_txt(
        &challenge.challenge_name,
        state.config.dns_server,
        state.config.dns_timeout_seconds,
    )
    .await
    .map_err(|error| match error {
        RssError::Timeout(_) => AppError::from_api(ApiError::Conflict(
            "domain verification DNS lookup timed out".into(),
        )),
        _ => AppError::from_api(ApiError::Conflict(
            "domain verification DNS lookup failed".into(),
        )),
    })?;
    let matched = records
        .iter()
        .any(|record| record.trim() == challenge.txt_value);
    if !matched {
        return Err(AppError::from_api(ApiError::Conflict(
            "verification TXT record was not found or did not match".into(),
        )));
    }
    let verified = state
        .store
        .mark_domain_verified(&auth.org_id, &project.id, &challenge.domain)
        .map_err(AppError::from)?;
    let actor = actor_for(&auth);
    state
        .store
        .audit(
            &auth.org_id,
            Some(&project.id),
            &actor,
            "domain.verified",
            Some(&verified.domain),
            "success",
        )
        .map_err(AppError::from)?;
    Ok(ok_envelope(verified, None))
}

async fn delete_domain(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((project_id, domain_name)): Path<(String, String)>,
) -> Result<Response, AppError> {
    let auth = user_auth(&state, &headers).await?;
    require_owner(&auth)?;
    let project = load_project_scoped(&state, &auth, &project_id)?;
    let removed = state
        .store
        .delete_domain(&auth.org_id, &project.id, &domain_name)
        .map_err(AppError::from)?;
    if !removed {
        return Err(AppError::not_found());
    }
    let actor = actor_for(&auth);
    state
        .store
        .audit(
            &auth.org_id,
            Some(&project.id),
            &actor,
            "domain.delete",
            Some(&domain_name),
            "success",
        )
        .map_err(AppError::from)?;
    Ok(ok_envelope(
        json!({ "domain": domain_name, "deleted": true }),
        None,
    ))
}

async fn get_scan_source(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(scan_id): Path<String>,
) -> Result<Response, AppError> {
    let auth = user_auth(&state, &headers).await?;
    require_owner(&auth)?;
    let snapshot = state
        .store
        .get_source_snapshot(&auth.org_id, auth.project_id.as_deref(), &scan_id)
        .map_err(AppError::from)?
        .ok_or_else(AppError::not_found)?;
    let actor = actor_for(&auth);
    state
        .store
        .audit(
            &auth.org_id,
            auth.project_id.as_deref(),
            &actor,
            "source.download",
            Some(&scan_id),
            "success",
        )
        .map_err(AppError::from)?;
    Ok(ok_envelope(snapshot, None))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RetentionRequest {
    retention_days: Option<u32>,
}

async fn run_retention(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Json<RetentionRequest>, JsonRejection>,
) -> Result<Response, AppError> {
    let auth = user_auth(&state, &headers).await?;
    require_owner(&auth)?;
    if let Some(scope) = auth.project_id.as_deref() {
        let _ = scope;
        return Err(AppError::forbidden(
            "organization-wide retention requires an organization-scoped owner token",
        ));
    }
    let body = parse_json(body)?;
    let days = body.retention_days.unwrap_or(30);
    let cutoff = retention_cutoff(days)?;
    let report: RetentionReport = state
        .store
        .purge_older_than(&cutoff)
        .map_err(AppError::from)?;
    let actor = actor_for(&auth);
    state
        .store
        .audit(
            &auth.org_id,
            None,
            &actor,
            "admin.retention",
            None,
            "success",
        )
        .map_err(AppError::from)?;
    Ok(ok_envelope(report, None))
}

/// Build the Axum router with every route, limit and auth check.
pub fn router(state: AppState) -> Router {
    let max_body = state.config.max_body_bytes;
    Router::new()
        .route("/", get(ui_index))
        .route("/ui", get(ui_index))
        .route("/ui/", get(ui_index))
        .route("/ui/app.js", get(ui_app_js))
        .route("/ui/style.css", get(ui_style_css))
        .route("/health", get(health))
        .route("/v1/auth/login", post(auth_login))
        .route("/v1/auth/logout", post(auth_logout))
        .route("/v1/auth/me", get(auth_me))
        .route("/v1/auth/oidc/start", get(oidc_start))
        .route("/v1/auth/oidc/callback", get(oidc_callback))
        .route("/v1/users", get(list_users).post(create_user))
        .route("/v1/users/{id}/disable", post(disable_user))
        .route("/v1/projects", get(list_projects).post(create_project))
        .route("/v1/projects/{id}", get(get_project))
        .route(
            "/v1/projects/{id}/domains",
            get(list_domains).post(create_domain),
        )
        .route(
            "/v1/projects/{id}/domains/{domain}/verify",
            post(verify_domain),
        )
        .route("/v1/projects/{id}/domains/{domain}", delete(delete_domain))
        .route("/v1/tokens", post(create_token))
        .route("/v1/tokens/{id}/revoke", post(revoke_token))
        .route("/v1/scans", get(list_scans).post(create_scan))
        .route("/v1/scans/{id}", get(get_scan))
        .route("/v1/scans/{id}/cancel", post(cancel_scan))
        .route("/v1/scans/{id}/findings", get(scan_findings))
        .route("/v1/scans/{id}/report", get(scan_report))
        .route("/v1/scans/{id}/source", get(get_scan_source))
        .route("/v1/admin/retention", post(run_retention))
        .route("/v1/findings", get(list_findings))
        .route("/v1/findings/{id}", get(get_finding))
        .route("/v1/findings/{id}/status", post(update_finding_status))
        .route("/v1/audit", get(list_audit))
        .route("/v1/agents", get(list_agents))
        .route("/v1/agents/enroll", post(enroll_agent))
        .route("/v1/agents/{id}", get(get_agent))
        .route("/v1/agents/{id}/revoke", post(revoke_agent))
        .route("/v1/agent/heartbeat", post(agent_heartbeat))
        .route("/v1/agent/claim", post(agent_claim))
        .route("/v1/agent/scans/import", post(agent_import_report))
        .route("/v1/agent/scans/{id}/source", post(agent_upload_source))
        .route("/v1/agent/scans/{id}/report", post(agent_submit_report))
        .route("/v1/agent/scans/{id}/fail", post(agent_fail_scan))
        .route("/v1/agent/revoke", post(agent_revoke_self))
        .fallback(fallback_not_found)
        .layer(DefaultBodyLimit::max(max_body))
        .with_state(state)
}

/// Serve the API on an existing TCP listener until shutdown.
pub async fn serve(listener: tokio::net::TcpListener, state: AppState) -> rss_core::Result<()> {
    axum::serve(listener, router(state))
        .await
        .map_err(|error| RssError::Io(std::io::Error::other(error.to_string())))
}

/// Bind `state.config.bind_addr` and serve until shutdown.
pub async fn run_server(state: AppState) -> rss_core::Result<()> {
    let addr = state.config.bind_addr;
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(RssError::Io)?;
    serve(listener, state).await
}
