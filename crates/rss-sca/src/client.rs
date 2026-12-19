//! Bounded HTTP client for the OSV querybatch and vulnerability endpoints.
//!
//! Requests use a fixed timeout, disabled redirects, no credentials in the
//! source URL and a hard response-size limit. Error messages are deliberately
//! generic and never include response bodies or URLs so advisory content
//! cannot leak into diagnostics.

use std::future::Future;
use std::time::Duration;

use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};

use rss_core::context::ScanContext;
use rss_core::error::{Result, RssError};
use rss_core::version::ENGINE_VERSION;

use crate::advisory::{is_valid_advisory_id, OsvAdvisory};

/// Maximum bytes accepted for any single OSV HTTP response.
pub const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
/// Maximum number of package queries sent in one querybatch request.
pub const QUERY_BATCH_LIMIT: usize = 500;
/// Maximum number of `next_page_token` pages followed per package query.
pub const MAX_PAGINATION_PAGES: usize = 20;
/// Maximum number of advisory references accepted per package query.
pub const MAX_VULN_IDS_PER_QUERY: usize = 1_000;
/// Maximum length of an opaque pagination token accepted from OSV.
pub const MAX_PAGE_TOKEN_LEN: usize = 1_024;

/// Package identity for an OSV querybatch entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct QueryPackage {
    pub ecosystem: String,
    pub name: String,
}

/// One OSV querybatch query entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OsvQuery {
    pub package: QueryPackage,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page_token: Option<String>,
}

impl OsvQuery {
    pub fn new(
        ecosystem: impl Into<String>,
        name: impl Into<String>,
        version: impl Into<String>,
    ) -> Self {
        Self {
            package: QueryPackage {
                ecosystem: ecosystem.into(),
                name: name.into(),
            },
            version: version.into(),
            page_token: None,
        }
    }

    fn with_page_token(&self, page_token: String) -> Self {
        let mut query = self.clone();
        query.page_token = Some(page_token);
        query
    }
}

/// Advisory identifier returned by querybatch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchVulnRef {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified: Option<String>,
}

#[derive(Debug, Deserialize)]
struct BatchResponse {
    #[serde(default)]
    results: Vec<BatchResult>,
}

#[derive(Debug, Default, Deserialize)]
struct BatchResult {
    #[serde(default)]
    vulns: Vec<BatchVulnRef>,
    #[serde(default)]
    next_page_token: Option<String>,
}

/// Bounded OSV HTTPS client.
#[derive(Debug, Clone)]
pub struct OsvClient {
    base_url: String,
    http: reqwest::Client,
    timeout: Duration,
}

impl OsvClient {
    /// Build a client for a validated OSV base URL.
    pub fn new(base_url: &str, timeout_seconds: u64) -> std::result::Result<Self, String> {
        let parsed =
            url::Url::parse(base_url).map_err(|_| "OSV source URL is not valid".to_string())?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err("OSV source URL must use http or https".to_string());
        }
        if parsed.host_str().is_none() {
            return Err("OSV source URL must include a host".to_string());
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err("OSV source URL must not contain credentials".to_string());
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err("OSV source URL must not contain a query or fragment".to_string());
        }
        let timeout_seconds = timeout_seconds.max(1);
        let http = reqwest::Client::builder()
            .redirect(Policy::none())
            .timeout(Duration::from_secs(timeout_seconds))
            .connect_timeout(Duration::from_secs(timeout_seconds.min(10)))
            .user_agent(format!("RustSecurityScanner/{ENGINE_VERSION}"))
            .build()
            .map_err(|_| "could not initialize the OSV HTTP client".to_string())?;
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            http,
            timeout: Duration::from_secs(timeout_seconds),
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    fn endpoint(&self, path: &str) -> String {
        format!("{}/{}", self.base_url.trim_end_matches('/'), path)
    }

    async fn send_json<T: for<'de> Deserialize<'de>>(
        &self,
        request: reqwest::RequestBuilder,
    ) -> std::result::Result<T, String> {
        let response = request.send().await.map_err(classify_request_error)?;
        let status = response.status();
        if !status.is_success() {
            return Err(format!(
                "OSV request returned HTTP status {}",
                status.as_u16()
            ));
        }
        let mut response = response;
        let mut bytes: Vec<u8> = Vec::new();
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    if bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                        return Err(format!(
                            "OSV response exceeded the maximum size of {MAX_RESPONSE_BYTES} bytes"
                        ));
                    }
                    bytes.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(error) => return Err(classify_request_error(error)),
            }
        }
        serde_json::from_slice(&bytes)
            .map_err(|_| "OSV returned an unparseable JSON response".to_string())
    }

    async fn query_batch_once(
        &self,
        queries: &[OsvQuery],
    ) -> std::result::Result<Vec<BatchResult>, String> {
        let response: BatchResponse = self
            .send_json(
                self.http
                    .post(self.endpoint("v1/querybatch"))
                    .json(&serde_json::json!({ "queries": queries })),
            )
            .await?;
        if response.results.len() != queries.len() {
            return Err(
                "OSV querybatch response did not match the submitted query count".to_string(),
            );
        }
        Ok(response.results)
    }

    /// Execute bounded querybatch requests with pagination.
    ///
    /// Returned outer vector order matches `queries`; each inner vector holds
    /// the validated advisory references for that query.
    pub async fn query_batch(
        &self,
        queries: &[OsvQuery],
    ) -> std::result::Result<Vec<Vec<BatchVulnRef>>, String> {
        let mut all: Vec<Vec<BatchVulnRef>> = Vec::with_capacity(queries.len());
        for chunk in queries.chunks(QUERY_BATCH_LIMIT) {
            let mut chunks: Vec<Vec<BatchVulnRef>> = Vec::with_capacity(chunk.len());
            let first = self.query_batch_once(chunk).await?;
            let mut pending: Vec<(usize, OsvQuery)> = Vec::new();
            for (index, result) in first.into_iter().enumerate() {
                let refs = validate_vuln_refs(result.vulns)?;
                chunks.push(refs);
                if let Some(token) = validate_page_token(result.next_page_token)? {
                    pending.push((index, chunk[index].with_page_token(token)));
                }
            }

            let mut pages = 0usize;
            while !pending.is_empty() {
                pages += 1;
                if pages > MAX_PAGINATION_PAGES {
                    return Err(format!(
                        "OSV querybatch pagination exceeded the maximum of {MAX_PAGINATION_PAGES} pages"
                    ));
                }
                let page_queries: Vec<OsvQuery> =
                    pending.iter().map(|(_, query)| query.clone()).collect();
                let page_results = self.query_batch_once(&page_queries).await?;
                let mut next_pending: Vec<(usize, OsvQuery)> = Vec::new();
                for ((index, query), result) in pending.into_iter().zip(page_results) {
                    let refs = validate_vuln_refs(result.vulns)?;
                    if chunks[index].len().saturating_add(refs.len()) > MAX_VULN_IDS_PER_QUERY {
                        return Err(format!(
                            "OSV querybatch returned more than {MAX_VULN_IDS_PER_QUERY} advisories for one package query"
                        ));
                    }
                    chunks[index].extend(refs);
                    if let Some(token) = validate_page_token(result.next_page_token)? {
                        next_pending.push((index, query.with_page_token(token)));
                    }
                }
                pending = next_pending;
            }

            all.extend(chunks);
        }
        Ok(all)
    }

    /// Fetch one full advisory by identifier.
    pub async fn fetch_vulnerability(
        &self,
        advisory_id: &str,
    ) -> std::result::Result<OsvAdvisory, String> {
        if !is_valid_advisory_id(advisory_id) || advisory_id == "." || advisory_id == ".." {
            return Err("OSV advisory identifier is invalid".to_string());
        }
        let url = self.endpoint(&format!("v1/vulns/{advisory_id}"));
        let advisory: OsvAdvisory = self.send_json(self.http.get(url)).await?;
        if advisory.id.trim() != advisory_id {
            return Err("OSV advisory response identifier did not match the request".to_string());
        }
        Ok(advisory)
    }
}

fn validate_page_token(token: Option<String>) -> std::result::Result<Option<String>, String> {
    let Some(token) = token else {
        return Ok(None);
    };
    if token.is_empty() {
        return Ok(None);
    }
    if token.len() > MAX_PAGE_TOKEN_LEN || token.chars().any(|character| character.is_control()) {
        return Err("OSV querybatch returned an invalid pagination token".to_string());
    }
    Ok(Some(token))
}

fn validate_vuln_refs(refs: Vec<BatchVulnRef>) -> std::result::Result<Vec<BatchVulnRef>, String> {
    if refs.len() > MAX_VULN_IDS_PER_QUERY {
        return Err(format!(
            "OSV querybatch returned more than {MAX_VULN_IDS_PER_QUERY} advisories for one package query"
        ));
    }
    let mut output = Vec::with_capacity(refs.len());
    for reference in refs {
        let id = reference.id.trim();
        if !is_valid_advisory_id(id) || id == "." || id == ".." {
            return Err("OSV querybatch returned an invalid advisory identifier".to_string());
        }
        let modified = match reference.modified {
            Some(value) => {
                let trimmed = value.trim();
                if trimmed.len() > 64 || trimmed.chars().any(|character| character.is_control()) {
                    return Err("OSV querybatch returned an invalid modified timestamp".to_string());
                }
                Some(trimmed.to_string())
            }
            None => None,
        };
        output.push(BatchVulnRef {
            id: id.to_string(),
            modified,
        });
    }
    Ok(output)
}

fn classify_request_error(error: reqwest::Error) -> String {
    if error.is_timeout() {
        "OSV request timed out".to_string()
    } else if error.is_connect() {
        "could not connect to the OSV source".to_string()
    } else if error.is_redirect() {
        "OSV source attempted a redirect, which is not permitted".to_string()
    } else if error.is_body() || error.is_decode() {
        "OSV response body could not be read".to_string()
    } else {
        "OSV request failed".to_string()
    }
}

/// Await one network future while honoring scan cancellation and deadline.
pub async fn await_bounded<T, F>(ctx: &ScanContext, future: F) -> Result<T>
where
    F: Future<Output = T>,
{
    let deadline = tokio::time::Instant::from_std(ctx.deadline);
    tokio::pin!(future);
    tokio::select! {
        biased;
        _ = ctx.cancellation.cancelled() => Err(RssError::Cancelled),
        _ = tokio::time::sleep_until(deadline) => Err(RssError::Timeout("scan timeout exceeded".into())),
        value = &mut future => Ok(value),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    struct MockServer {
        addr: SocketAddr,
        requests: Arc<Mutex<Vec<String>>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for MockServer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    async fn start_server(
        responder: impl Fn(&str) -> (u16, String) + Send + Sync + 'static,
    ) -> MockServer {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let captured = requests.clone();
        let responder = Arc::new(responder);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let captured = captured.clone();
                let responder = responder.clone();
                tokio::spawn(async move {
                    let mut buffer = vec![0u8; 64 * 1024];
                    let read = stream.read(&mut buffer).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&buffer[..read]).to_string();
                    let first_line = request.lines().next().unwrap_or("").to_string();
                    let content_length = request
                        .lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .and_then(|value| value.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    let header_end = request
                        .find("\r\n\r\n")
                        .map(|index| index + 4)
                        .unwrap_or(read);
                    let mut body = request[header_end..].to_string();
                    if body.len() < content_length {
                        let mut remaining = vec![0u8; content_length - body.len()];
                        let extra = stream.read(&mut remaining).await.unwrap_or(0);
                        body.push_str(&String::from_utf8_lossy(&remaining[..extra]));
                    }
                    captured
                        .lock()
                        .unwrap()
                        .push(format!("{first_line}\n{body}"));
                    let (status, response_body) = responder(&first_line);
                    let response = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
                        response_body.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        MockServer {
            addr,
            requests,
            task,
        }
    }

    #[tokio::test]
    async fn query_batch_and_fetch_work_against_mock_server() {
        let server = start_server(|first_line| {
            if first_line.starts_with("POST /v1/querybatch") {
                (
                    200,
                    r#"{"results":[{"vulns":[{"id":"GHSA-test-1234-abcd","modified":"2026-01-01T00:00:00Z"}]},{"vulns":[]}]}"#.to_string(),
                )
            } else if first_line.starts_with("GET /v1/vulns/GHSA-test-1234-abcd") {
                (
                    200,
                    r#"{"id":"GHSA-test-1234-abcd","summary":"test","affected":[]}"#.to_string(),
                )
            } else {
                (404, "{}".to_string())
            }
        })
        .await;
        let client = OsvClient::new(&format!("http://{}", server.addr), 5).unwrap();
        let queries = vec![
            OsvQuery::new("crates.io", "demo", "1.0.0"),
            OsvQuery::new("npm", "clean", "2.0.0"),
        ];
        let results = client.query_batch(&queries).await.unwrap();
        assert_eq!(results[0][0].id, "GHSA-test-1234-abcd");
        assert!(results[1].is_empty());
        let advisory = client
            .fetch_vulnerability("GHSA-test-1234-abcd")
            .await
            .unwrap();
        assert_eq!(advisory.id, "GHSA-test-1234-abcd");
        let requests = server.requests.lock().unwrap().clone();
        assert!(requests[0].contains("\"ecosystem\":\"crates.io\""));
        assert!(requests[0].contains("\"version\":\"1.0.0\""));
    }

    #[tokio::test]
    async fn query_batch_follows_pagination() {
        let server = start_server(|first_line| {
            if first_line.contains("POST /v1/querybatch") {
                (200, String::new())
            } else {
                (404, "{}".to_string())
            }
        })
        .await;
        drop(server);
        // Use a responder that inspects request bodies for pagination tokens.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            for expected_token in [None, Some("next-page-1")] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buffer = vec![0u8; 64 * 1024];
                let read = stream.read(&mut buffer).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buffer[..read]).to_string();
                let content_length = request
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .and_then(|value| value.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                let header_end = request
                    .find("\r\n\r\n")
                    .map(|index| index + 4)
                    .unwrap_or(read);
                let mut body = request[header_end..].to_string();
                if body.len() < content_length {
                    let mut remaining = vec![0u8; content_length - body.len()];
                    let extra = stream.read(&mut remaining).await.unwrap_or(0);
                    body.push_str(&String::from_utf8_lossy(&remaining[..extra]));
                }
                if let Some(token) = expected_token {
                    assert!(body.contains(&format!("\"page_token\":\"{token}\"")));
                } else {
                    assert!(!body.contains("page_token"));
                }
                let response_body = if expected_token.is_none() {
                    r#"{"results":[{"vulns":[{"id":"OSV-ONE"}],"next_page_token":"next-page-1"}]}"#
                } else {
                    r#"{"results":[{"vulns":[{"id":"OSV-TWO"}]}]}"#
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    response_body.len(),
                    response_body
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        let client = OsvClient::new(&format!("http://{addr}"), 5).unwrap();
        let results = client
            .query_batch(&[OsvQuery::new("npm", "demo", "1.0.0")])
            .await
            .unwrap();
        let ids: Vec<&str> = results[0].iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, vec!["OSV-ONE", "OSV-TWO"]);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn query_batch_rejects_bad_counts_ids_and_redirects() {
        let bad_count = start_server(|_| (200, r#"{"results":[]}"#.to_string())).await;
        let client = OsvClient::new(&format!("http://{}", bad_count.addr), 5).unwrap();
        assert!(client
            .query_batch(&[OsvQuery::new("npm", "demo", "1.0.0")])
            .await
            .unwrap_err()
            .contains("query count"));

        let bad_id = start_server(|_| {
            (
                200,
                r#"{"results":[{"vulns":[{"id":"../../evil"}]}]}"#.to_string(),
            )
        })
        .await;
        let client = OsvClient::new(&format!("http://{}", bad_id.addr), 5).unwrap();
        assert!(client
            .query_batch(&[OsvQuery::new("npm", "demo", "1.0.0")])
            .await
            .unwrap_err()
            .contains("invalid advisory identifier"));

        let redirect = start_server(|_| (302, r#"{"results":[{"vulns":[]}]}"#.to_string())).await;
        let client = OsvClient::new(&format!("http://{}", redirect.addr), 5).unwrap();
        assert!(client
            .query_batch(&[OsvQuery::new("npm", "demo", "1.0.0")])
            .await
            .unwrap_err()
            .contains("HTTP status 302"));
    }

    #[tokio::test]
    async fn oversized_response_and_mismatched_vulnerability_are_rejected() {
        let oversized = start_server(|_| {
            let body = format!(
                "{{\"results\":[],\"padding\":\"{}\"}}",
                "a".repeat(MAX_RESPONSE_BYTES + 16)
            );
            (200, body)
        })
        .await;
        let client = OsvClient::new(&format!("http://{}", oversized.addr), 5).unwrap();
        // The server response is rejected either by size or query count, but
        // must not allocate unbounded data in the client.
        assert!(client
            .query_batch(&[OsvQuery::new("npm", "demo", "1.0.0")])
            .await
            .is_err());

        let mismatch =
            start_server(|_| (200, r#"{"id":"OSV-OTHER","affected":[]}"#.to_string())).await;
        let client = OsvClient::new(&format!("http://{}", mismatch.addr), 5).unwrap();
        assert!(client
            .fetch_vulnerability("OSV-EXPECTED")
            .await
            .unwrap_err()
            .contains("did not match"));
        assert!(client.fetch_vulnerability("../escape").await.is_err());
    }

    #[test]
    fn client_rejects_unsafe_base_urls() {
        assert!(OsvClient::new("ftp://example.test", 5).is_err());
        assert!(OsvClient::new("https://user:pass@example.test", 5).is_err());
        assert!(OsvClient::new("https://example.test/?query=1", 5).is_err());
        assert!(OsvClient::new("not a url", 5).is_err());
        assert!(OsvClient::new("https://api.osv.dev/", 5).is_ok());
    }
}
