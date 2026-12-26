//! Integration and security tests for the RSS HTTP API.

use std::collections::BTreeMap;

use axum::body::Body;
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use axum::Router;
use rss_api::model::{ApiEnvelope, ApiScanJob, Role};
use rss_api::{router, ApiConfig, AppState, Store};
use rss_core::context::ScanTarget;
use rss_core::model::{
    Confidence, Evidence, Finding, FindingCategory, FindingStatus, Location, ScanReport,
    ScanStatus, ScanSummary, Severity, ToolInfo,
};
use serde_json::{json, Value};
use tower::ServiceExt;

const ADMIN_ONE: &str = "owner-token-one-0123456789";
const ADMIN_TWO: &str = "owner-token-two-0123456789";

fn state() -> AppState {
    let store = Store::open_in_memory().expect("in-memory store");
    store.bootstrap_admin(ADMIN_ONE).expect("bootstrap admin");
    AppState::new(
        store,
        ApiConfig {
            require_verified_domains: false,
            ..ApiConfig::default()
        },
    )
}

fn state_with(config: ApiConfig) -> AppState {
    let store = Store::open_in_memory().expect("in-memory store");
    store.bootstrap_admin(ADMIN_ONE).expect("bootstrap admin");
    AppState::new(store, config)
}

fn make_app(state: AppState) -> Router {
    router(state)
}

struct Response {
    status: StatusCode,
    headers: HeaderMap,
    bytes: Vec<u8>,
}

impl Response {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.bytes).unwrap_or_else(|error| {
            panic!(
                "body is not JSON ({error}): {}",
                String::from_utf8_lossy(&self.bytes)
            )
        })
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.bytes).to_string()
    }

    fn error_type(&self) -> String {
        self.json()["error"]["type"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    }
}

async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> Response {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let request = match body {
        Some(value) => builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(value.to_string()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    Response {
        status,
        headers,
        bytes,
    }
}

async fn get(app: &Router, uri: &str, token: &str) -> Response {
    send(app, Method::GET, uri, Some(token), None).await
}

async fn post(app: &Router, uri: &str, token: &str, body: Value) -> Response {
    send(app, Method::POST, uri, Some(token), Some(body)).await
}

async fn create_project(app: &Router, token: &str, name: &str) -> String {
    let response = post(
        app,
        "/v1/projects",
        token,
        json!({ "name": name, "description": "test project" }),
    )
    .await;
    assert_eq!(response.status, StatusCode::CREATED, "{}", response.text());
    response.json()["data"]["id"]
        .as_str()
        .expect("project id")
        .to_string()
}

async fn issue_token(
    app: &Router,
    owner: &str,
    project_id: Option<&str>,
    role: Role,
) -> (String, String) {
    let mut body = json!({ "role": role });
    if let Some(project_id) = project_id {
        body["project_id"] = json!(project_id);
    }
    let response = post(app, "/v1/tokens", owner, body).await;
    assert_eq!(response.status, StatusCode::CREATED, "{}", response.text());
    let value = response.json();
    let token = value["data"]["token"].as_str().unwrap().to_string();
    let token_id = value["data"]["token_id"].as_str().unwrap().to_string();
    (token, token_id)
}

fn sample_finding(id: &str, snippet: &str) -> Finding {
    Finding {
        id: id.to_string(),
        rule_id: "rss.secret.test".into(),
        category: FindingCategory::Secret,
        severity: Severity::High,
        confidence: Confidence::High,
        title: "Hardcoded credential".into(),
        description: "A credential is embedded in source.".into(),
        location: Location::file("src/config.rs", Some(10)),
        evidence: Evidence::new("credential detected")
            .with_snippet(snippet)
            .with_attribute("fingerprint", "sha256:abc123"),
        remediation: "Rotate the credential.".into(),
        references: vec!["https://example.test/rule".into()],
        status: FindingStatus::New,
        first_seen: "2026-01-01T00:00:00Z".into(),
        last_seen: "2026-01-01T00:00:00Z".into(),
        engine_version: "0.1.0".into(),
        rule_version: "1".into(),
    }
}

fn report_for(scan_id: &str, target: ScanTarget, findings: Vec<Finding>) -> ScanReport {
    ScanReport {
        schema_version: "1.0.0".into(),
        scan_id: scan_id.to_string(),
        tool: ToolInfo::default(),
        target,
        status: ScanStatus::Completed,
        started_at: "2026-01-01T00:00:00Z".into(),
        completed_at: "2026-01-01T00:00:01Z".into(),
        duration_ms: 1000,
        engines: vec![],
        summary: ScanSummary::from_findings(&findings),
        findings,
        diagnostics: vec![],
        dependencies: vec![],
        metadata: BTreeMap::new(),
        limitations: vec![],
    }
}

#[tokio::test]
async fn health_ui_and_unauthenticated_access() {
    let app = make_app(state());

    let health = send(&app, Method::GET, "/health", None, None).await;
    assert_eq!(health.status, StatusCode::OK);
    let body = health.json();
    assert_eq!(body["status"], "ok");
    assert_eq!(body["service"], "rss-api");
    assert_eq!(body["api_version"], "1.0.0");
    assert_eq!(body["schema_version"], "1.0.0");
    assert_eq!(
        health.headers.get(header::CACHE_CONTROL).unwrap(),
        "no-store, max-age=0"
    );

    let index = send(&app, Method::GET, "/", None, None).await;
    assert_eq!(index.status, StatusCode::OK);
    assert!(index.text().contains("/ui/app.js"));
    let csp = index
        .headers
        .get(header::CONTENT_SECURITY_POLICY)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("default-src 'self'"));
    assert!(csp.contains("frame-ancestors 'none'"));
    assert_eq!(
        index.headers.get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
        "nosniff"
    );
    assert_eq!(index.headers.get(header::X_FRAME_OPTIONS).unwrap(), "DENY");

    let js = send(&app, Method::GET, "/ui/app.js", None, None).await;
    assert_eq!(js.status, StatusCode::OK);
    assert!(js
        .headers
        .get(header::CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap()
        .starts_with("application/javascript"));
    assert!(!js.text().contains("innerHTML"));

    let css = send(&app, Method::GET, "/ui/style.css", None, None).await;
    assert_eq!(css.status, StatusCode::OK);

    let missing = send(&app, Method::GET, "/does-not-exist", None, None).await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    assert_eq!(missing.error_type(), "not_found");

    let no_token = send(&app, Method::GET, "/v1/projects", None, None).await;
    assert_eq!(no_token.status, StatusCode::UNAUTHORIZED);
    assert_eq!(no_token.error_type(), "auth");
    assert_eq!(
        no_token.headers.get(header::WWW_AUTHENTICATE).unwrap(),
        "Bearer"
    );

    let bad_token = get(&app, "/v1/projects", "not-a-real-token").await;
    assert_eq!(bad_token.status, StatusCode::UNAUTHORIZED);

    let wrong_scheme = send(&app, Method::GET, "/v1/projects", None, None).await;
    assert_eq!(wrong_scheme.status, StatusCode::UNAUTHORIZED);
    let request = Request::builder()
        .method(Method::GET)
        .uri("/v1/projects")
        .header(header::AUTHORIZATION, "Basic abc")
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn projects_tokens_roles_scopes_and_cross_tenant_isolation() {
    let state = state();
    state.store.bootstrap_admin(ADMIN_TWO).unwrap();
    let app = make_app(state.clone());

    let p1 = create_project(&app, ADMIN_ONE, "Project One").await;
    let other = create_project(&app, ADMIN_ONE, "Project Other").await;
    let p2 = create_project(&app, ADMIN_TWO, "Project Two").await;

    let list = get(&app, "/v1/projects", ADMIN_ONE).await;
    assert_eq!(list.status, StatusCode::OK);
    let envelope: ApiEnvelope<Vec<rss_api::ApiProject>> =
        serde_json::from_slice(&list.bytes).unwrap();
    assert_eq!(envelope.schema_version, "1.0.0");
    assert_eq!(envelope.meta.api_version, "1.0.0");
    assert_eq!(envelope.meta.server, "rss-api");
    assert_eq!(envelope.data.len(), 2);
    assert!(envelope.data.iter().all(|project| project.id != p2));

    let cross_get = get(&app, &format!("/v1/projects/{p1}"), ADMIN_TWO).await;
    assert_eq!(cross_get.status, StatusCode::NOT_FOUND);
    assert_eq!(cross_get.error_type(), "not_found");

    let other_get = get(&app, &format!("/v1/projects/{p1}"), ADMIN_ONE).await;
    assert_eq!(other_get.status, StatusCode::OK);
    assert_eq!(other_get.json()["data"]["name"], "Project One");

    // Project-scoped member token.
    let (member, _) = issue_token(&app, ADMIN_ONE, Some(&p1), Role::Member).await;
    let member_projects = get(&app, "/v1/projects", &member).await;
    assert_eq!(member_projects.status, StatusCode::OK);
    let envelope: ApiEnvelope<Vec<rss_api::ApiProject>> =
        serde_json::from_slice(&member_projects.bytes).unwrap();
    assert_eq!(envelope.data.len(), 1);
    assert_eq!(envelope.data[0].id, p1);

    // Members cannot create projects, issue tokens or read the audit log.
    let create_denied = post(&app, "/v1/projects", &member, json!({ "name": "Denied" })).await;
    assert_eq!(create_denied.status, StatusCode::FORBIDDEN);
    assert_eq!(create_denied.error_type(), "forbidden");

    let token_denied = post(&app, "/v1/tokens", &member, json!({ "role": "member" })).await;
    assert_eq!(token_denied.status, StatusCode::FORBIDDEN);

    let audit_denied = get(&app, "/v1/audit", &member).await;
    assert_eq!(audit_denied.status, StatusCode::FORBIDDEN);

    // Project scope cannot be escaped when creating or reading resources.
    let other_scan = post(
        &app,
        "/v1/scans",
        &member,
        json!({
            "project_id": other,
            "target_url": "https://example.test",
            "authorized": true
        }),
    )
    .await;
    assert_eq!(other_scan.status, StatusCode::FORBIDDEN);

    let p2_scan = post(
        &app,
        "/v1/scans",
        &member,
        json!({
            "project_id": p2,
            "target_url": "https://example.test",
            "authorized": true
        }),
    )
    .await;
    assert_eq!(p2_scan.status, StatusCode::NOT_FOUND);

    // Global and project-scoped owner tokens can issue tokens only within their scope.
    let (scoped_owner, _) = issue_token(&app, ADMIN_ONE, Some(&p1), Role::Owner).await;
    let scoped_create = post(
        &app,
        "/v1/tokens",
        &scoped_owner,
        json!({ "role": "owner" }),
    )
    .await;
    assert_eq!(scoped_create.status, StatusCode::FORBIDDEN);

    let scoped_other = post(
        &app,
        "/v1/tokens",
        &scoped_owner,
        json!({ "role": "member", "project_id": other }),
    )
    .await;
    assert_eq!(scoped_other.status, StatusCode::FORBIDDEN);

    let scoped_ok = post(
        &app,
        "/v1/tokens",
        &scoped_owner,
        json!({ "role": "member", "project_id": p1 }),
    )
    .await;
    assert_eq!(scoped_ok.status, StatusCode::CREATED);

    let past_expiry = post(
        &app,
        "/v1/tokens",
        ADMIN_ONE,
        json!({ "role": "member", "expires_at": 1 }),
    )
    .await;
    assert_eq!(past_expiry.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(past_expiry.error_type(), "validation");

    let unknown_project_token = post(
        &app,
        "/v1/tokens",
        ADMIN_ONE,
        json!({ "role": "member", "project_id": "proj-missing" }),
    )
    .await;
    assert_eq!(unknown_project_token.status, StatusCode::NOT_FOUND);

    // Revocation takes effect immediately.
    let (revoked_token, revoked_id) = issue_token(&app, ADMIN_ONE, Some(&p1), Role::Member).await;
    assert_eq!(
        get(&app, "/v1/projects", &revoked_token).await.status,
        StatusCode::OK
    );
    let revoke = post(
        &app,
        &format!("/v1/tokens/{revoked_id}/revoke"),
        ADMIN_ONE,
        json!({}),
    )
    .await;
    assert_eq!(revoke.status, StatusCode::OK);
    assert_eq!(revoke.json()["data"]["revoked"], Value::Bool(true));
    assert_eq!(
        get(&app, "/v1/projects", &revoked_token).await.status,
        StatusCode::UNAUTHORIZED
    );
    let revoke_again = post(
        &app,
        &format!("/v1/tokens/{revoked_id}/revoke"),
        ADMIN_ONE,
        json!({}),
    )
    .await;
    assert_eq!(revoke_again.status, StatusCode::NOT_FOUND);

    // Expired tokens (created directly in the store) are rejected.
    let bootstrap = state
        .store
        .bootstrap_admin(ADMIN_ONE)
        .expect("existing admin");
    let expired = state
        .store
        .create_user_token(&bootstrap.org_id, None, Role::Member, Some(1))
        .unwrap();
    let expired_response = get(&app, "/v1/projects", &expired.token).await;
    assert_eq!(expired_response.status, StatusCode::UNAUTHORIZED);

    // Owners from another organization can never see this organization's tenant data.
    let cross_create_scan = post(
        &app,
        "/v1/scans",
        ADMIN_TWO,
        json!({
            "project_id": p1,
            "target_url": "https://example.test",
            "authorized": true
        }),
    )
    .await;
    assert_eq!(cross_create_scan.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn scan_validation_quotas_limits_pagination_and_audit() {
    let config = ApiConfig {
        max_projects: 3,
        max_active_scans: 1,
        max_page_limit: 10,
        require_verified_domains: false,
        ..Default::default()
    };
    let app = make_app(state_with(config));

    let p1 = create_project(&app, ADMIN_ONE, "P1").await;
    let _p2 = create_project(&app, ADMIN_ONE, "P2").await;
    let _p3 = create_project(&app, ADMIN_ONE, "P3").await;
    let quota = post(&app, "/v1/projects", ADMIN_ONE, json!({ "name": "P4" })).await;
    assert_eq!(quota.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(quota.error_type(), "limit_exceeded");

    // Validation of names and JSON shape.
    let empty_name = post(&app, "/v1/projects", ADMIN_ONE, json!({ "name": "  " })).await;
    assert_eq!(empty_name.status, StatusCode::UNPROCESSABLE_ENTITY);
    let unknown_field = post(
        &app,
        "/v1/projects",
        ADMIN_ONE,
        json!({ "name": "x", "org_id": "forged" }),
    )
    .await;
    assert_eq!(unknown_field.status, StatusCode::UNPROCESSABLE_ENTITY);

    // Pagination.
    let page1 = get(&app, "/v1/projects?limit=2", ADMIN_ONE).await;
    assert_eq!(page1.status, StatusCode::OK);
    let value = page1.json();
    assert_eq!(value["data"].as_array().unwrap().len(), 2);
    assert_eq!(value["pagination"]["has_more"], true);
    let cursor = value["pagination"]["cursor"].as_str().unwrap().to_string();
    let page2 = get(
        &app,
        &format!("/v1/projects?limit=2&cursor={cursor}"),
        ADMIN_ONE,
    )
    .await;
    let value2 = page2.json();
    assert_eq!(value2["data"].as_array().unwrap().len(), 1);
    assert_eq!(value2["pagination"]["has_more"], false);
    let bad_limit = get(&app, "/v1/projects?limit=0", ADMIN_ONE).await;
    assert_eq!(bad_limit.status, StatusCode::UNPROCESSABLE_ENTITY);
    let bad_limit_high = get(&app, "/v1/projects?limit=11", ADMIN_ONE).await;
    assert_eq!(bad_limit_high.status, StatusCode::UNPROCESSABLE_ENTITY);
    let bad_cursor = get(&app, "/v1/projects?cursor=invalid", ADMIN_ONE).await;
    assert_eq!(bad_cursor.status, StatusCode::UNPROCESSABLE_ENTITY);
    let unknown_query = get(&app, "/v1/projects?org_id=other", ADMIN_ONE).await;
    assert_eq!(unknown_query.status, StatusCode::UNPROCESSABLE_ENTITY);

    // Scan creation requires explicit authorization and a valid target URL.
    let unauthorized = post(
        &app,
        "/v1/scans",
        ADMIN_ONE,
        json!({ "project_id": p1, "target_url": "https://example.test" }),
    )
    .await;
    assert_eq!(unauthorized.status, StatusCode::FORBIDDEN);

    for target in [
        "ftp://example.test",
        "https://user:pass@example.test",
        "https://example.test/path#fragment",
        "not a url",
        "https://example.test/\n",
        "http://",
    ] {
        let response = post(
            &app,
            "/v1/scans",
            ADMIN_ONE,
            json!({
                "project_id": p1,
                "target_url": target,
                "authorized": true
            }),
        )
        .await;
        assert_eq!(
            response.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "target {target:?} should be rejected, got {}",
            response.text()
        );
    }

    let missing_project = post(
        &app,
        "/v1/scans",
        ADMIN_ONE,
        json!({
            "project_id": "proj-missing",
            "target_url": "https://example.test",
            "authorized": true
        }),
    )
    .await;
    assert_eq!(missing_project.status, StatusCode::NOT_FOUND);

    let created = post(
        &app,
        "/v1/scans",
        ADMIN_ONE,
        json!({
            "project_id": p1,
            "target_url": "https://example.test/path?query=1",
            "authorized": true,
            "options": { "tags": ["release"], "engines": ["dast"] }
        }),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let scan: ApiEnvelope<ApiScanJob> = serde_json::from_slice(&created.bytes).unwrap();
    assert_eq!(scan.data.status, ScanStatus::Queued);
    assert_eq!(scan.data.kind, "url");
    assert_eq!(scan.data.tags, vec!["release"]);
    let scan_id = scan.data.id.clone();

    let second = post(
        &app,
        "/v1/scans",
        ADMIN_ONE,
        json!({
            "project_id": p1,
            "target_url": "https://example.test",
            "authorized": true
        }),
    )
    .await;
    assert_eq!(second.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(second.error_type(), "limit_exceeded");

    let bad_options = post(
        &app,
        "/v1/scans",
        ADMIN_ONE,
        json!({
            "project_id": p1,
            "target_url": "https://example.test",
            "authorized": true,
            "options": { "engines": ["unknown"] }
        }),
    )
    .await;
    // Active scan quota is checked after option validation.
    assert_eq!(bad_options.status, StatusCode::UNPROCESSABLE_ENTITY);

    let cancel = post(
        &app,
        &format!("/v1/scans/{scan_id}/cancel"),
        ADMIN_ONE,
        json!({}),
    )
    .await;
    assert_eq!(cancel.status, StatusCode::OK);
    assert_eq!(cancel.json()["data"]["status"], "cancelled");
    let cancel_again = post(
        &app,
        &format!("/v1/scans/{scan_id}/cancel"),
        ADMIN_ONE,
        json!({}),
    )
    .await;
    assert_eq!(cancel_again.status, StatusCode::CONFLICT);
    assert_eq!(cancel_again.error_type(), "conflict");

    let report = get(
        &app,
        &format!("/v1/scans/{scan_id}/report?format=json"),
        ADMIN_ONE,
    )
    .await;
    assert_eq!(report.status, StatusCode::NOT_FOUND);

    // Filters reject unknown enum values.
    let bad_filter = get(&app, "/v1/findings?severity=extreme", ADMIN_ONE).await;
    assert_eq!(bad_filter.status, StatusCode::UNPROCESSABLE_ENTITY);

    // Audit log is append-only and scoped, and redacts sensitive values.
    let audit = get(&app, "/v1/audit?limit=10", ADMIN_ONE).await;
    assert_eq!(audit.status, StatusCode::OK);
    let audit_value = audit.json();
    let actions: Vec<&str> = audit_value["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|event| event["action"].as_str())
        .collect();
    assert!(actions.contains(&"project.create"));
    assert!(actions.contains(&"scan.create"));
    assert!(actions.contains(&"scan.cancel"));
    let audit_text = audit.text();
    assert!(!audit_text.contains(ADMIN_ONE));

    // Body-size limit is enforced and mapped to the stable error envelope.
    let tiny = ApiConfig {
        max_body_bytes: 32,
        ..Default::default()
    };
    let tiny_app = make_app(state_with(tiny));
    let oversized = post(
        &tiny_app,
        "/v1/projects",
        ADMIN_ONE,
        json!({ "name": "this body is definitely longer than thirty-two bytes" }),
    )
    .await;
    assert_eq!(oversized.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(oversized.error_type(), "limit_exceeded");

    // Per-token rate limit.
    let limited = ApiConfig {
        max_requests_per_minute: 1,
        ..Default::default()
    };
    let limited_app = make_app(state_with(limited));
    assert_eq!(
        get(&limited_app, "/v1/projects", ADMIN_ONE).await.status,
        StatusCode::OK
    );
    let rate_limited = get(&limited_app, "/v1/projects", ADMIN_ONE).await;
    assert_eq!(rate_limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(rate_limited.error_type(), "limit_exceeded");
}

#[tokio::test]
async fn agent_enrollment_scan_lifecycle_reports_and_revocation() {
    let config = ApiConfig {
        max_findings_per_report: 5,
        require_verified_domains: false,
        ..Default::default()
    };
    let state = state_with(config);
    state.store.bootstrap_admin(ADMIN_TWO).unwrap();
    let app = make_app(state.clone());

    let p1 = create_project(&app, ADMIN_ONE, "Project One").await;
    let p2 = create_project(&app, ADMIN_TWO, "Project Two").await;

    // Enroll agent one.
    let enroll = post(
        &app,
        "/v1/agents/enroll",
        ADMIN_ONE,
        json!({ "project_id": p1, "name": "agent-one" }),
    )
    .await;
    assert_eq!(enroll.status, StatusCode::CREATED, "{}", enroll.text());
    let enroll_value = enroll.json();
    let agent_id = enroll_value["data"]["agent_id"]
        .as_str()
        .unwrap()
        .to_string();
    let agent_token = enroll_value["data"]["token"].as_str().unwrap().to_string();
    assert!(agent_token.starts_with("rss_agt_"));

    let agents = get(&app, "/v1/agents?project_id=", ADMIN_ONE).await;
    assert_eq!(agents.status, StatusCode::OK);
    assert!(!agents.text().contains(&agent_token));
    let agent_get = get(&app, &format!("/v1/agents/{agent_id}"), ADMIN_ONE).await;
    assert_eq!(agent_get.status, StatusCode::OK);
    assert_eq!(agent_get.json()["data"]["active"], true);
    assert!(!agent_get.text().contains(&agent_token));

    // Agent tokens and user tokens are not interchangeable.
    let user_as_agent = post(&app, "/v1/agent/heartbeat", ADMIN_ONE, json!({})).await;
    assert_eq!(user_as_agent.status, StatusCode::UNAUTHORIZED);
    let agent_as_user = get(&app, "/v1/projects", &agent_token).await;
    assert_eq!(agent_as_user.status, StatusCode::UNAUTHORIZED);

    let heartbeat = post(&app, "/v1/agent/heartbeat", &agent_token, json!({})).await;
    assert_eq!(heartbeat.status, StatusCode::OK);
    assert_eq!(heartbeat.json()["data"]["agent_id"], agent_id);
    assert_eq!(heartbeat.json()["data"]["project_id"], p1);

    // Create and claim a URL scan.
    let created = post(
        &app,
        "/v1/scans",
        ADMIN_ONE,
        json!({
            "project_id": p1,
            "target_url": "https://example.test/",
            "authorized": true
        }),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED);
    let scan_id = created.json()["data"]["id"].as_str().unwrap().to_string();

    let claim = post(&app, "/v1/agent/claim", &agent_token, json!({})).await;
    assert_eq!(claim.status, StatusCode::OK);
    let claim_value = claim.json();
    assert_eq!(claim_value["data"]["job"]["scan"]["id"], scan_id);
    assert_eq!(
        claim_value["data"]["job"]["target_url"],
        "https://example.test/"
    );
    let empty_claim = post(&app, "/v1/agent/claim", &agent_token, json!({})).await;
    assert_eq!(empty_claim.json()["data"]["job"], Value::Null);

    // Reports must match the claimed scan, target kind, terminal status and limits.
    let mut wrong_id = report_for(
        "scan-wrong",
        ScanTarget::url("https://example.test/"),
        vec![],
    );
    let response = post(
        &app,
        &format!("/v1/agent/scans/{scan_id}/report"),
        &agent_token,
        serde_json::to_value(&wrong_id).unwrap(),
    )
    .await;
    assert_eq!(response.status, StatusCode::UNPROCESSABLE_ENTITY);
    wrong_id.scan_id = scan_id.clone();

    let mut repository_report = report_for(&scan_id, ScanTarget::repository("/tmp/repo"), vec![]);
    let response = post(
        &app,
        &format!("/v1/agent/scans/{scan_id}/report"),
        &agent_token,
        serde_json::to_value(&repository_report).unwrap(),
    )
    .await;
    assert_eq!(response.status, StatusCode::UNPROCESSABLE_ENTITY);
    repository_report.scan_id = scan_id.clone();

    let mut running_report = report_for(&scan_id, ScanTarget::url("https://example.test/"), vec![]);
    running_report.status = ScanStatus::Running;
    let response = post(
        &app,
        &format!("/v1/agent/scans/{scan_id}/report"),
        &agent_token,
        serde_json::to_value(&running_report).unwrap(),
    )
    .await;
    assert_eq!(response.status, StatusCode::UNPROCESSABLE_ENTITY);

    let too_many = report_for(
        &scan_id,
        ScanTarget::url("https://example.test/"),
        (0..6)
            .map(|index| sample_finding(&format!("RSS-MANY-{index}"), "snippet"))
            .collect(),
    );
    let response = post(
        &app,
        &format!("/v1/agent/scans/{scan_id}/report"),
        &agent_token,
        serde_json::to_value(&too_many).unwrap(),
    )
    .await;
    assert_eq!(response.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(response.error_type(), "limit_exceeded");

    // Submit a valid report with an evidence snippet: the cloud must strip it.
    let report = report_for(
        &scan_id,
        ScanTarget::url("https://example.test/"),
        vec![sample_finding(
            "RSS-TEST-1",
            "SECRET_SNIPPET=should-not-be-stored",
        )],
    );
    let submit = post(
        &app,
        &format!("/v1/agent/scans/{scan_id}/report"),
        &agent_token,
        serde_json::to_value(&report).unwrap(),
    )
    .await;
    assert_eq!(submit.status, StatusCode::OK, "{}", submit.text());
    let submit_value = submit.json();
    assert_eq!(submit_value["data"]["status"], "completed");
    assert_eq!(submit_value["data"]["findings_count"], 1);
    assert_eq!(submit_value["data"]["summary"]["total"], 1);
    let stored_report_json = get(
        &app,
        &format!("/v1/scans/{scan_id}/report?format=json"),
        ADMIN_ONE,
    )
    .await;
    assert_eq!(stored_report_json.status, StatusCode::OK);
    let stored_report: ApiEnvelope<ScanReport> =
        serde_json::from_slice(&stored_report_json.bytes).unwrap();
    assert_eq!(stored_report.data.findings.len(), 1);
    assert!(stored_report.data.findings[0].evidence.snippets.is_empty());
    assert!(!stored_report_json.text().contains("should-not-be-stored"));

    // Findings are queryable, filterable, updateable, and status changes appear in reports.
    let findings = get(&app, "/v1/scans", ADMIN_ONE).await;
    assert_eq!(findings.status, StatusCode::OK);
    let all_findings = get(
        &app,
        &format!("/v1/findings?scan_id={scan_id}&severity=high&status=new"),
        ADMIN_ONE,
    )
    .await;
    assert_eq!(all_findings.status, StatusCode::OK);
    let all_value = all_findings.json();
    assert_eq!(all_value["data"].as_array().unwrap().len(), 1);
    let finding_id = all_value["data"][0]["id"].as_str().unwrap().to_string();
    assert!(all_value["data"][0]["evidence_summary"].is_string());

    let updated = post(
        &app,
        &format!("/v1/findings/{finding_id}/status"),
        ADMIN_ONE,
        json!({ "status": "confirmed" }),
    )
    .await;
    assert_eq!(updated.status, StatusCode::OK);
    assert_eq!(updated.json()["data"]["status"], "confirmed");

    let report_after = get(
        &app,
        &format!("/v1/scans/{scan_id}/report?format=json"),
        ADMIN_ONE,
    )
    .await;
    let report_after: ApiEnvelope<ScanReport> =
        serde_json::from_slice(&report_after.bytes).unwrap();
    assert_eq!(
        report_after.data.findings[0].status,
        FindingStatus::Confirmed
    );

    let sarif = get(
        &app,
        &format!("/v1/scans/{scan_id}/report?format=sarif"),
        ADMIN_ONE,
    )
    .await;
    assert_eq!(sarif.status, StatusCode::OK);
    assert!(sarif.json()["data"]["runs"].is_array());

    let html = get(
        &app,
        &format!("/v1/scans/{scan_id}/report?format=html"),
        ADMIN_ONE,
    )
    .await;
    assert_eq!(html.status, StatusCode::OK);
    assert!(html.text().contains("<!DOCTYPE html>"));
    assert!(html
        .headers
        .get(header::CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap()
        .starts_with("text/html"));

    let bad_format = get(
        &app,
        &format!("/v1/scans/{scan_id}/report?format=xml"),
        ADMIN_ONE,
    )
    .await;
    assert_eq!(bad_format.status, StatusCode::UNPROCESSABLE_ENTITY);

    // Cross-tenant access is denied for users and agents.
    assert_eq!(
        get(&app, &format!("/v1/scans/{scan_id}"), ADMIN_TWO)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get(
            &app,
            &format!("/v1/scans/{scan_id}/report?format=json"),
            ADMIN_TWO
        )
        .await
        .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get(&app, &format!("/v1/findings/{finding_id}"), ADMIN_TWO)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        post(
            &app,
            &format!("/v1/findings/{finding_id}/status"),
            ADMIN_TWO,
            json!({ "status": "resolved" })
        )
        .await
        .status,
        StatusCode::NOT_FOUND
    );

    let enroll_two = post(
        &app,
        "/v1/agents/enroll",
        ADMIN_TWO,
        json!({ "project_id": p2, "name": "agent-two" }),
    )
    .await;
    assert_eq!(enroll_two.status, StatusCode::CREATED);
    let agent_two_token = enroll_two.json()["data"]["token"]
        .as_str()
        .unwrap()
        .to_string();
    let cross_report = post(
        &app,
        &format!("/v1/agent/scans/{scan_id}/report"),
        &agent_two_token,
        serde_json::to_value(&report).unwrap(),
    )
    .await;
    assert_eq!(cross_report.status, StatusCode::NOT_FOUND);
    let cross_claim = post(&app, "/v1/agent/claim", &agent_two_token, json!({})).await;
    assert_eq!(cross_claim.json()["data"]["job"], Value::Null);

    // Cancel a claimed scan: a later report conflicts.
    let second_scan = post(
        &app,
        "/v1/scans",
        ADMIN_ONE,
        json!({
            "project_id": p1,
            "target_url": "https://example.test/second",
            "authorized": true
        }),
    )
    .await;
    let second_id = second_scan.json()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let claim = post(&app, "/v1/agent/claim", &agent_token, json!({})).await;
    assert_eq!(claim.json()["data"]["job"]["scan"]["id"], second_id);
    let cancel = post(
        &app,
        &format!("/v1/scans/{second_id}/cancel"),
        ADMIN_ONE,
        json!({}),
    )
    .await;
    assert_eq!(cancel.status, StatusCode::OK);
    let late_report = report_for(
        &second_id,
        ScanTarget::url("https://example.test/second"),
        vec![],
    );
    let late = post(
        &app,
        &format!("/v1/agent/scans/{second_id}/report"),
        &agent_token,
        serde_json::to_value(&late_report).unwrap(),
    )
    .await;
    assert_eq!(late.status, StatusCode::CONFLICT);

    // Failed claims are recorded with redacted errors.
    let third_scan = post(
        &app,
        "/v1/scans",
        ADMIN_ONE,
        json!({
            "project_id": p1,
            "target_url": "https://example.test/third",
            "authorized": true
        }),
    )
    .await;
    let third_id = third_scan.json()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let claim = post(&app, "/v1/agent/claim", &agent_token, json!({})).await;
    assert_eq!(claim.json()["data"]["job"]["scan"]["id"], third_id);
    let empty_error = post(
        &app,
        &format!("/v1/agent/scans/{third_id}/fail"),
        &agent_token,
        json!({ "error": "  " }),
    )
    .await;
    assert_eq!(empty_error.status, StatusCode::UNPROCESSABLE_ENTITY);
    let failed = post(
        &app,
        &format!("/v1/agent/scans/{third_id}/fail"),
        &agent_token,
        json!({ "error": "target timed out" }),
    )
    .await;
    assert_eq!(failed.status, StatusCode::OK);
    assert_eq!(failed.json()["data"]["status"], "failed");
    assert_eq!(failed.json()["data"]["error"], "target timed out");

    // Owner revokes agent one; its token stops working.
    let revoked = post(
        &app,
        &format!("/v1/agents/{agent_id}/revoke"),
        ADMIN_ONE,
        json!({}),
    )
    .await;
    assert_eq!(revoked.status, StatusCode::OK);
    assert_eq!(revoked.json()["data"]["active"], false);
    assert!(revoked.json()["data"]["revoked_at"].is_string());
    assert_eq!(
        post(&app, "/v1/agent/heartbeat", &agent_token, json!({}))
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );

    // Members cannot enroll or revoke agents.
    let (member, _) = issue_token(&app, ADMIN_ONE, Some(&p1), Role::Member).await;
    let denied_enroll = post(
        &app,
        "/v1/agents/enroll",
        &member,
        json!({ "project_id": p1, "name": "denied" }),
    )
    .await;
    assert_eq!(denied_enroll.status, StatusCode::FORBIDDEN);
    let denied_revoke = post(
        &app,
        &format!("/v1/agents/{agent_id}/revoke"),
        &member,
        json!({}),
    )
    .await;
    assert_eq!(denied_revoke.status, StatusCode::FORBIDDEN);

    // Self-revocation works and is immediate.
    let enroll_three = post(
        &app,
        "/v1/agents/enroll",
        ADMIN_ONE,
        json!({ "project_id": p1, "name": "agent-three" }),
    )
    .await;
    let agent_three = enroll_three.json()["data"]["token"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        post(&app, "/v1/agent/heartbeat", &agent_three, json!({}))
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        post(&app, "/v1/agent/revoke", &agent_three, json!({}))
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        post(&app, "/v1/agent/heartbeat", &agent_three, json!({}))
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );

    // Audit log recorded the lifecycle without exposing tokens or snippets.
    let audit = get(&app, "/v1/audit?limit=200", ADMIN_ONE).await;
    assert_eq!(audit.status, StatusCode::OK);
    let text = audit.text();
    for action in [
        "agent.enroll",
        "agent.claim",
        "agent.report",
        "agent.fail",
        "agent.revoke",
        "agent.revoke_self",
        "finding.update_status",
    ] {
        assert!(text.contains(action), "missing audit action {action}");
    }
    assert!(!text.contains(&agent_token));
    assert!(!text.contains("should-not-be-stored"));
}

#[tokio::test]
async fn repository_import_and_explicit_source_upload() {
    let config = ApiConfig {
        max_source_upload_files: 2,
        max_source_upload_chars: 64,
        ..Default::default()
    };
    let app = make_app(state_with(config));
    let p1 = create_project(&app, ADMIN_ONE, "Repo Project").await;

    let enroll = post(
        &app,
        "/v1/agents/enroll",
        ADMIN_ONE,
        json!({ "project_id": p1, "name": "repo-agent" }),
    )
    .await;
    let agent_token = enroll.json()["data"]["token"].as_str().unwrap().to_string();

    let report = report_for(
        "scan-repo-1",
        ScanTarget::repository("/home/private/checkout/secret-repo"),
        vec![sample_finding("RSS-REPO-1", "raw source snippet")],
    );
    let imported = post(
        &app,
        "/v1/agent/scans/import",
        &agent_token,
        serde_json::to_value(&report).unwrap(),
    )
    .await;
    assert_eq!(imported.status, StatusCode::CREATED, "{}", imported.text());
    let imported_value = imported.json();
    assert_eq!(imported_value["data"]["kind"], "repository");
    assert!(!imported_value["data"]["target"]
        .as_str()
        .unwrap()
        .contains("raw source"));
    let scan_id = imported_value["data"]["id"].as_str().unwrap().to_string();

    let fetched = get(&app, &format!("/v1/scans/{scan_id}"), ADMIN_ONE).await;
    assert_eq!(fetched.status, StatusCode::OK);
    assert_eq!(fetched.json()["data"]["kind"], "repository");
    assert!(!fetched.text().contains("raw source snippet"));
    assert!(!fetched.text().contains("/home/private"));
    assert_eq!(fetched.json()["data"]["target"], "secret-repo");

    let stored = get(
        &app,
        &format!("/v1/scans/{scan_id}/report?format=json"),
        ADMIN_ONE,
    )
    .await;
    let stored: ApiEnvelope<ScanReport> = serde_json::from_slice(&stored.bytes).unwrap();
    assert!(stored.data.findings[0].evidence.snippets.is_empty());

    // Duplicate scan IDs are rejected.
    let duplicate = post(
        &app,
        "/v1/agent/scans/import",
        &agent_token,
        serde_json::to_value(&report).unwrap(),
    )
    .await;
    assert_eq!(duplicate.status, StatusCode::CONFLICT);

    // Source upload requires explicit opt-in and safe relative paths.
    let source_body = json!({
        "explicit_opt_in": true,
        "files": [{ "path": "src/lib.rs", "content": "fn main() {}" }]
    });
    let not_opted = post(
        &app,
        &format!("/v1/agent/scans/{scan_id}/source"),
        &agent_token,
        json!({
            "explicit_opt_in": false,
            "files": [{ "path": "src/lib.rs", "content": "fn main() {}" }]
        }),
    )
    .await;
    assert_eq!(not_opted.status, StatusCode::FORBIDDEN);

    for path in ["/etc/passwd", "../escape.txt", "a/../../b", "C:\\temp\\x"] {
        let bad = post(
            &app,
            &format!("/v1/agent/scans/{scan_id}/source"),
            &agent_token,
            json!({
                "explicit_opt_in": true,
                "files": [{ "path": path, "content": "data" }]
            }),
        )
        .await;
        assert_eq!(
            bad.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "path {path:?} must be rejected"
        );
    }

    // Source is not uploaded by default: until this explicit call it is absent.
    let audit_before = get(&app, "/v1/audit?limit=200", ADMIN_ONE).await;
    assert!(!audit_before.text().contains("agent.source_upload"));

    let uploaded = post(
        &app,
        &format!("/v1/agent/scans/{scan_id}/source"),
        &agent_token,
        source_body,
    )
    .await;
    assert_eq!(uploaded.status, StatusCode::CREATED, "{}", uploaded.text());
    let value = uploaded.json();
    assert_eq!(value["data"]["files_count"], 1);
    assert_eq!(value["data"]["total_chars"], "fn main() {}".len());

    let duplicate_upload = post(
        &app,
        &format!("/v1/agent/scans/{scan_id}/source"),
        &agent_token,
        json!({
            "explicit_opt_in": true,
            "files": [{ "path": "src/other.rs", "content": "fn main() {}" }]
        }),
    )
    .await;
    assert_eq!(duplicate_upload.status, StatusCode::CONFLICT);

    // Too many files / too many characters are rejected.
    let too_many = post(
        &app,
        &format!("/v1/agent/scans/{scan_id}/source"),
        &agent_token,
        json!({
            "explicit_opt_in": true,
            "files": [
                { "path": "a.txt", "content": "x" },
                { "path": "b.txt", "content": "x" },
                { "path": "c.txt", "content": "x" }
            ]
        }),
    )
    .await;
    assert_eq!(too_many.status, StatusCode::TOO_MANY_REQUESTS);

    let audit_after = get(&app, "/v1/audit?limit=200", ADMIN_ONE).await;
    assert!(audit_after.text().contains("explicit_opt_in"));
    assert!(!audit_after.text().contains("fn main() {}"));
}

#[tokio::test]
async fn data_persists_across_store_reopen_and_bootstrap_is_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rss.sqlite3");

    let project_id;
    {
        let store = Store::open(&path).unwrap();
        let first = store.bootstrap_admin(ADMIN_ONE).unwrap();
        let second = store.bootstrap_admin(ADMIN_ONE).unwrap();
        assert_eq!(first.org_id, second.org_id);
        assert_eq!(first.token_id, second.token_id);
        project_id = store
            .create_project_limited(&first.org_id, "Persisted", None, 10)
            .unwrap()
            .id;
    }

    let store = Store::open(&path).unwrap();
    let auth = store.authenticate_user(ADMIN_ONE).unwrap().unwrap();
    assert_eq!(auth.role, Role::Owner);
    let project = store
        .get_project(&auth.org_id, &project_id)
        .unwrap()
        .unwrap();
    assert_eq!(project.name, "Persisted");
    assert!(store
        .get_project(&auth.org_id, "proj-missing")
        .unwrap()
        .is_none());
}
