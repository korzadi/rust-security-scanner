//! Mock-server integration tests for GitHub, GitLab and webhook connectors.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use rss_core::config::IntegrationsConfig;
use rss_core::context::ScanTarget;
use rss_core::model::{
    Confidence, Evidence, Finding, FindingCategory, FindingStatus, Location, ScanReport,
    ScanStatus, ScanSummary, Severity, ToolInfo,
};
use rss_integrations::{
    hmac_sha256_hex, render_github_issue_body, render_github_issue_title, render_gitlab_issue_body,
    render_gitlab_issue_title, render_status_description, render_webhook_payload,
    verify_webhook_signature, CheckState, GitHubClient, GitHubRepo, GitLabClient, IssueOutcome,
    WebhookClient,
};
use serde_json::{json, Value};

const FAKE_SECRET: &str = "ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD";

#[derive(Clone, Debug)]
struct MockIssue {
    number: u64,
    title: String,
    body: String,
    labels: Vec<String>,
}

#[derive(Default)]
struct MockState {
    github_issues: Vec<MockIssue>,
    github_comments: Vec<(u64, String)>,
    github_statuses: Vec<Value>,
    gitlab_issues: Vec<MockIssue>,
    gitlab_notes: Vec<(u64, String)>,
    gitlab_statuses: Vec<Value>,
    webhook_flaky_calls: usize,
    webhook_always_fail: bool,
    webhook_requests: Vec<WebhookRecord>,
}

struct WebhookRecord {
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

#[derive(Clone)]
struct MockServer {
    state: Arc<Mutex<MockState>>,
}

fn sample_finding() -> Finding {
    Finding {
        id: "RSS-INT-1".into(),
        rule_id: "rss.secret.github_token".into(),
        category: FindingCategory::Secret,
        severity: Severity::High,
        confidence: Confidence::High,
        title: format!("Exposed token {FAKE_SECRET}"),
        description: format!("Credential found: {FAKE_SECRET}"),
        location: Location::file("src/config.rs", Some(7)),
        evidence: Evidence::new(format!("token={FAKE_SECRET}"))
            .with_snippet(format!("let token = \"{FAKE_SECRET}\";"))
            .with_attribute("fingerprint", "sha256:abc"),
        remediation: format!("Rotate {FAKE_SECRET} and use a secret store."),
        references: vec![format!("https://example.test/ref?token={FAKE_SECRET}")],
        status: FindingStatus::New,
        first_seen: "2026-01-01T00:00:00Z".into(),
        last_seen: "2026-01-01T00:00:00Z".into(),
        engine_version: "0.1.0".into(),
        rule_version: "1".into(),
    }
}

fn sample_report() -> ScanReport {
    let finding = sample_finding();
    ScanReport {
        schema_version: "1.0.0".into(),
        scan_id: "scan-integration".into(),
        tool: ToolInfo::default(),
        target: ScanTarget::url("https://user:pass@example.test/?token=abc123"),
        status: ScanStatus::Completed,
        started_at: "2026-01-01T00:00:00Z".into(),
        completed_at: "2026-01-01T00:00:01Z".into(),
        duration_ms: 1000,
        engines: vec![],
        summary: ScanSummary::from_findings(std::slice::from_ref(&finding)),
        findings: vec![finding],
        diagnostics: vec![],
        dependencies: vec![],
        metadata: BTreeMap::new(),
        limitations: vec!["assessment only".into()],
    }
}

async fn github_search(
    State(mock): State<MockServer>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let auth = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if auth != "Bearer github-token" {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    let q = query.get("q").cloned().unwrap_or_default();
    let marker = q.split('"').nth(1).unwrap_or("");
    let state = mock.state.lock().unwrap();
    let items: Vec<Value> = state
        .github_issues
        .iter()
        .filter(|issue| issue.body.contains(marker))
        .map(|issue| {
            json!({
                "number": issue.number,
                "html_url": format!("http://mock/github/{}/{}", issue.number, issue.number)
            })
        })
        .collect();
    Json(json!({ "items": items })).into_response()
}

async fn github_create_issue(
    State(mock): State<MockServer>,
    headers: HeaderMap,
    Path((owner, repo)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> Response {
    let auth = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if auth != "Bearer github-token" {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    if owner != "acme" || repo != "app" {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    }
    let mut state = mock.state.lock().unwrap();
    let number = state.github_issues.len() as u64 + 1;
    let labels = body["labels"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    state.github_issues.push(MockIssue {
        number,
        title: body["title"].as_str().unwrap_or_default().to_string(),
        body: body["body"].as_str().unwrap_or_default().to_string(),
        labels,
    });
    (
        StatusCode::CREATED,
        Json(json!({
            "number": number,
            "html_url": format!("http://mock/github/issues/{number}")
        })),
    )
        .into_response()
}

async fn github_comment(
    State(mock): State<MockServer>,
    headers: HeaderMap,
    Path((_owner, _repo, number)): Path<(String, String, u64)>,
    Json(body): Json<Value>,
) -> Response {
    let auth = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if auth != "Bearer github-token" {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    mock.state.lock().unwrap().github_comments.push((
        number,
        body["body"].as_str().unwrap_or_default().to_string(),
    ));
    (StatusCode::CREATED, Json(json!({ "id": 1 }))).into_response()
}

async fn github_status(
    State(mock): State<MockServer>,
    headers: HeaderMap,
    Path((_owner, _repo, sha)): Path<(String, String, String)>,
    Json(body): Json<Value>,
) -> Response {
    let auth = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if auth != "Bearer github-token" {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    let mut body = body;
    body["sha"] = json!(sha);
    mock.state.lock().unwrap().github_statuses.push(body);
    (StatusCode::CREATED, Json(json!({ "id": 1 }))).into_response()
}

async fn gitlab_search(
    State(mock): State<MockServer>,
    headers: HeaderMap,
    Path(project): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let token = headers
        .get("private-token")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if token != "gitlab-token" || project != "123" {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    let search = query.get("search").cloned().unwrap_or_default();
    let state = mock.state.lock().unwrap();
    let items: Vec<Value> = state
        .gitlab_issues
        .iter()
        .filter(|issue| issue.body.contains(&search))
        .map(|issue| {
            json!({
                "iid": issue.number,
                "web_url": format!("http://mock/gitlab/issues/{}", issue.number)
            })
        })
        .collect();
    Json(items).into_response()
}

async fn gitlab_create_issue(
    State(mock): State<MockServer>,
    headers: HeaderMap,
    Path(project): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let token = headers
        .get("private-token")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if token != "gitlab-token" || project != "123" {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    let mut state = mock.state.lock().unwrap();
    let iid = state.gitlab_issues.len() as u64 + 1;
    state.gitlab_issues.push(MockIssue {
        number: iid,
        title: body["title"].as_str().unwrap_or_default().to_string(),
        body: body["description"].as_str().unwrap_or_default().to_string(),
        labels: body["labels"]
            .as_str()
            .map(|value| value.split(',').map(str::to_string).collect())
            .unwrap_or_default(),
    });
    (
        StatusCode::CREATED,
        Json(json!({
            "iid": iid,
            "web_url": format!("http://mock/gitlab/issues/{iid}")
        })),
    )
        .into_response()
}

async fn gitlab_note(
    State(mock): State<MockServer>,
    headers: HeaderMap,
    Path((project, iid)): Path<(String, u64)>,
    Json(body): Json<Value>,
) -> Response {
    let token = headers
        .get("private-token")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if token != "gitlab-token" || project != "123" {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    mock.state
        .lock()
        .unwrap()
        .gitlab_notes
        .push((iid, body["body"].as_str().unwrap_or_default().to_string()));
    (StatusCode::CREATED, Json(json!({ "id": 1 }))).into_response()
}

async fn gitlab_status(
    State(mock): State<MockServer>,
    headers: HeaderMap,
    Path((project, sha)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> Response {
    let token = headers
        .get("private-token")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if token != "gitlab-token" || project != "123" {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    let mut body = body;
    body["sha"] = json!(sha);
    mock.state.lock().unwrap().gitlab_statuses.push(body);
    (StatusCode::CREATED, Json(json!({ "id": 1 }))).into_response()
}

async fn webhook_handler(
    State(mock): State<MockServer>,
    Path(path): Path<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let mut state = mock.state.lock().unwrap();
    let mut header_map = HashMap::new();
    for (name, value) in headers.iter() {
        if let Ok(text) = value.to_str() {
            header_map.insert(name.as_str().to_ascii_lowercase(), text.to_string());
        }
    }
    state.webhook_requests.push(WebhookRecord {
        path: path.clone(),
        headers: header_map,
        body: body.to_vec(),
    });
    if path == "flaky" {
        state.webhook_flaky_calls += 1;
        if state.webhook_flaky_calls <= 2 {
            return (StatusCode::SERVICE_UNAVAILABLE, "retry").into_response();
        }
    }
    if path == "fail" || state.webhook_always_fail {
        return (StatusCode::INTERNAL_SERVER_ERROR, "failure").into_response();
    }
    (StatusCode::OK, "ok").into_response()
}

async fn start_mock() -> (String, MockServer) {
    let mock = MockServer {
        state: Arc::new(Mutex::new(MockState::default())),
    };
    let app = Router::new()
        .route("/github/search/issues", get(github_search))
        .route(
            "/github/repos/{owner}/{repo}/issues",
            post(github_create_issue),
        )
        .route(
            "/github/repos/{owner}/{repo}/issues/{number}/comments",
            post(github_comment),
        )
        .route(
            "/github/repos/{owner}/{repo}/statuses/{sha}",
            post(github_status),
        )
        .route(
            "/gitlab/projects/{project}/issues",
            get(gitlab_search).post(gitlab_create_issue),
        )
        .route(
            "/gitlab/projects/{project}/issues/{iid}/notes",
            post(gitlab_note),
        )
        .route(
            "/gitlab/projects/{project}/statuses/{sha}",
            post(gitlab_status),
        )
        .route("/webhook/{path}", post(webhook_handler))
        .with_state(mock.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), mock)
}

fn config_for(base: &str) -> IntegrationsConfig {
    IntegrationsConfig {
        github_base_url: format!("{base}/github"),
        gitlab_base_url: format!("{base}/gitlab"),
        webhook_timeout_seconds: 2,
        webhook_max_retries: 2,
        allow_http_webhooks: true,
    }
}

#[tokio::test]
async fn github_issues_dedup_comments_status_and_redaction() {
    let (base, mock) = start_mock().await;
    let config = config_for(&base);
    let client = GitHubClient::new(&config, "github-token").unwrap();
    assert!(!format!("{client:?}").contains("github-token"));
    let repo = GitHubRepo::parse("acme/app").unwrap();
    assert!(GitHubRepo::parse("bad").is_err());
    assert!(GitHubRepo::parse("acme/app/extra").is_err());

    let report = sample_report();
    let finding = &report.findings[0];
    let title = render_github_issue_title(&report, finding);
    let body = render_github_issue_body(&report, finding);
    assert!(!title.contains(FAKE_SECRET));
    assert!(!body.contains(FAKE_SECRET));
    assert!(body.contains("<!-- rss-finding:RSS-INT-1 -->"));
    let marker = "rss-finding:RSS-INT-1";

    let created = client
        .create_issue(&repo, &title, &body, &["security".into()], marker)
        .await
        .unwrap();
    assert!(created.created());
    assert_eq!(created.number(), 1);
    let again = client
        .create_issue(&repo, &title, &body, &["security".into()], marker)
        .await
        .unwrap();
    assert_eq!(
        again,
        IssueOutcome::Existing {
            number: 1,
            url: "http://mock/github/1/1".into()
        }
    );
    {
        let state = mock.state.lock().unwrap();
        assert_eq!(state.github_issues.len(), 1);
        let issue = &state.github_issues[0];
        assert!(!issue.body.contains(FAKE_SECRET));
        assert!(!issue.title.contains(FAKE_SECRET));
        assert!(issue.body.contains("REDACTED"));
        assert_eq!(issue.labels, vec!["security"]);
    }

    client
        .comment_issue(&repo, 1, &format!("Additional detail: {FAKE_SECRET}"))
        .await
        .unwrap();
    client
        .create_status(
            &repo,
            "0123456789abcdef0123456789abcdef01234567",
            CheckState::Failure,
            "rss/security",
            &render_status_description(&report),
            Some("https://ci.example.test/scan/1"),
        )
        .await
        .unwrap();
    {
        let state = mock.state.lock().unwrap();
        assert_eq!(state.github_comments.len(), 1);
        assert!(!state.github_comments[0].1.contains(FAKE_SECRET));
        assert!(state.github_comments[0].1.contains("REDACTED"));
        assert_eq!(state.github_statuses.len(), 1);
        let status = &state.github_statuses[0];
        assert_eq!(status["state"], "failure");
        assert_eq!(status["context"], "rss/security");
        assert!(!status.to_string().contains(FAKE_SECRET));
        assert_eq!(status["sha"], "0123456789abcdef0123456789abcdef01234567");
    }

    // Invalid token, SHA, state and metadata are rejected.
    let bad_client = GitHubClient::new(&config, "wrong-token").unwrap();
    let error = bad_client
        .create_issue(&repo, &title, &body, &[], marker)
        .await
        .unwrap_err();
    assert!(matches!(error, rss_core::RssError::Unauthorized(_)));
    assert!(client
        .create_status(&repo, "not-a-sha", CheckState::Success, "rss", "ok", None)
        .await
        .is_err());
    assert!(CheckState::parse("bogus").is_err());
    assert!(client
        .create_issue(&repo, &title, &body, &[], "bad marker space")
        .await
        .is_err());
    assert!(GitHubClient::new(&config, "").is_err());
}

#[tokio::test]
async fn gitlab_issues_dedup_notes_status_and_redaction() {
    let (base, mock) = start_mock().await;
    let config = config_for(&base);
    let client = GitLabClient::new(&config, "gitlab-token").unwrap();
    assert!(!format!("{client:?}").contains("gitlab-token"));
    let report = sample_report();
    let finding = &report.findings[0];
    let title = render_gitlab_issue_title(&report, finding);
    let body = render_gitlab_issue_body(&report, finding);
    assert!(!title.contains(FAKE_SECRET));
    assert!(!body.contains(FAKE_SECRET));
    let marker = "rss-finding:RSS-INT-1";

    let created = client
        .create_issue("123", &title, &body, &["security".into()], marker)
        .await
        .unwrap();
    assert!(created.created());
    assert_eq!(created.number(), 1);
    let again = client
        .create_issue("123", &title, &body, &["security".into()], marker)
        .await
        .unwrap();
    assert_eq!(
        again,
        IssueOutcome::Existing {
            number: 1,
            url: "http://mock/gitlab/issues/1".into()
        }
    );
    {
        let state = mock.state.lock().unwrap();
        assert_eq!(state.gitlab_issues.len(), 1);
        let issue = &state.gitlab_issues[0];
        assert!(!issue.body.contains(FAKE_SECRET));
        assert!(issue.body.contains("REDACTED"));
        assert_eq!(issue.labels, vec!["security"]);
    }

    client
        .comment_issue("123", 1, &format!("Note {FAKE_SECRET}"))
        .await
        .unwrap();
    client
        .create_status(
            "123",
            "abcdef0123456789abcdef0123456789abcdef01",
            CheckState::Success,
            "rss/security",
            &render_status_description(&report),
            None,
        )
        .await
        .unwrap();
    {
        let state = mock.state.lock().unwrap();
        assert_eq!(state.gitlab_notes.len(), 1);
        assert!(!state.gitlab_notes[0].1.contains(FAKE_SECRET));
        assert!(state.gitlab_notes[0].1.contains("REDACTED"));
        let status = &state.gitlab_statuses[0];
        assert_eq!(status["state"], "success");
        assert_eq!(status["name"], "rss/security");
        assert!(!status.to_string().contains(FAKE_SECRET));
    }

    assert!(client
        .create_issue("abc", &title, &body, &[], marker)
        .await
        .is_err());
    let bad_client = GitLabClient::new(&config, "wrong-token").unwrap();
    let error = bad_client
        .create_issue("123", &title, &body, &[], marker)
        .await
        .unwrap_err();
    assert!(matches!(error, rss_core::RssError::Unauthorized(_)));
}

#[tokio::test]
async fn webhook_signing_retries_redaction_and_url_guards() {
    // Known HMAC-SHA256 test vector.
    assert_eq!(
        hmac_sha256_hex("key", b"The quick brown fox jumps over the lazy dog"),
        "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
    );
    let (base, mock) = start_mock().await;
    let config = config_for(&base);
    let client = WebhookClient::new(&config, Some("webhook-secret")).unwrap();
    assert!(!format!("{client:?}").contains("webhook-secret"));
    let report = sample_report();
    let payload = render_webhook_payload(&report);
    assert!(!payload.to_string().contains(FAKE_SECRET));
    assert!(payload.to_string().contains("REDACTED"));
    assert!(payload["findings"][0].get("snippets").is_none());
    assert_eq!(payload["findings_total"], 1);

    let url = format!("{base}/webhook/echo");
    let delivery = client
        .deliver(&url, "scan.completed", &payload)
        .await
        .unwrap();
    assert_eq!(delivery.status, 200);
    assert_eq!(delivery.attempts, 1);
    let second = client
        .deliver(&url, "scan.completed", &payload)
        .await
        .unwrap();
    assert_eq!(second.delivery_id, delivery.delivery_id);

    {
        let state = mock.state.lock().unwrap();
        assert_eq!(state.webhook_requests.len(), 2);
        let request = &state.webhook_requests[0];
        assert_eq!(request.path, "echo");
        assert_eq!(
            request.headers.get("x-rss-event").unwrap(),
            "scan.completed"
        );
        assert_eq!(
            request.headers.get("x-rss-delivery-id").unwrap(),
            &delivery.delivery_id
        );
        let signature = request.headers.get("x-rss-signature").unwrap();
        assert!(verify_webhook_signature(
            "webhook-secret",
            &request.body,
            signature
        ));
        assert!(!verify_webhook_signature(
            "wrong-secret",
            &request.body,
            signature
        ));
        assert!(!verify_webhook_signature(
            "webhook-secret",
            &request.body,
            "sha256=deadbeef"
        ));
        let text = String::from_utf8_lossy(&request.body);
        assert!(!text.contains(FAKE_SECRET));
        assert!(text.contains("REDACTED"));
        assert!(!text.contains("user:pass"));
    }

    // Retry transient 503 responses up to the configured limit.
    let flaky = client
        .deliver(&format!("{base}/webhook/flaky"), "scan.completed", &payload)
        .await
        .unwrap();
    assert_eq!(flaky.status, 200);
    assert_eq!(flaky.attempts, 3);
    assert_eq!(mock.state.lock().unwrap().webhook_flaky_calls, 3);

    // Permanent failure returns an error after retries.
    let failed = client
        .deliver(&format!("{base}/webhook/fail"), "scan.completed", &payload)
        .await
        .unwrap_err();
    assert!(matches!(failed, rss_core::RssError::Network(_)));

    // No signature header when no secret is configured.
    let unsigned = WebhookClient::new(&config, None).unwrap();
    unsigned
        .deliver(&format!("{base}/webhook/echo"), "scan.completed", &payload)
        .await
        .unwrap();
    let last = mock
        .state
        .lock()
        .unwrap()
        .webhook_requests
        .last()
        .map(|request| request.headers.contains_key("x-rss-signature"))
        .unwrap();
    assert!(!last);

    // URL / event / payload guards.
    let no_http = WebhookClient::new(
        &IntegrationsConfig {
            allow_http_webhooks: false,
            ..config.clone()
        },
        None,
    )
    .unwrap();
    assert!(no_http
        .deliver(&format!("{base}/webhook/echo"), "scan.completed", &payload)
        .await
        .is_err());
    for bad_url in [
        "http://example.test/hook",
        "http://169.254.169.254/latest",
        "http://metadata.google.internal/hook",
        "https://user:pass@example.test/hook",
        "https://example.test/hook#frag",
        "ftp://example.test/hook",
    ] {
        assert!(
            client
                .deliver(bad_url, "scan.completed", &payload)
                .await
                .is_err(),
            "URL {bad_url} should be rejected"
        );
    }
    assert!(client.deliver(&url, "bad event", &payload).await.is_err());
    assert!(WebhookClient::new(&config, Some("")).is_err());
}
