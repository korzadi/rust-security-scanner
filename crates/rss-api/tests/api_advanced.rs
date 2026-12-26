//! Integration tests for multi-user login, OIDC SSO, domain verification,
//! source retrieval, encryption at rest, backups and retention.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::State as AxumState;
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use axum::response::{IntoResponse, Response as AxumResponse};
use axum::routing::{get as axum_get, post as axum_post};
use axum::{Json, Router};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use rss_api::model::{ApiDomain, ApiEnvelope, ApiUser, Role};
use rss_api::oidc::OidcConfig;
use rss_api::{router, ApiConfig, AppState, Store};
use rss_core::model::FindingStatus;
use serde_json::{json, Value};
use tower::ServiceExt;

const ADMIN_ONE: &str = "owner-token-one-0123456789";
const ADMIN_TWO: &str = "owner-token-two-0123456789";

const TEST_OIDC_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCecaAr5al2e0Am
1kQ7I1cYwfK73ahGqw1n0/r1ZL1v2UL2AoOiZQxCNSbUHQn3S3CJFUukI0D2KY9y
ePlfY3otSx7qpBDfE7tphmlsEodXeRtcuW8ZXcfCJsXA1lZAyhEs1+Z1S/ZGDlOX
6f89CiJkjrFLtU9WrB22mhLLrnv7fBOxc+pwPuyitvICOmRuLhe21nPxtguTEIq7
K2pwHO5JsbkO7p8gPXnN+w1JiW2wJKVu5kB4PFaDzHqHqGeUBzZupfSPiXz6Y2oT
RaRnihRDSnnpYPVKY7u1eHwiejvc8X+CIHzBrWm/At0Ob9HJjvlYX9hiwvrXFuY9
yqHw4ULjAgMBAAECggEAAxrSzxZ+D01CKw80FYhmnZD9jxiZiFT5qd1rIL7kTLGQ
P006T5J7ECa0ZNohXhdqq552tcONc1+bka26vCkZ6e/wCxw3p99py5spzw1Kzngj
vystymDeexXM9oD/oQ4GEmiRNAd9cbe4PhUQRExB3AB/RYun89jLfBSV1LQIAjNP
KbR6WurgvfJQpsELdUdjpOxJ6a3J0ZZgWlgIcjCSe6nKI0Wi5VWV4hQmoUBDGPVX
iGGTt1aAqF/v7yghp7E6ftvMkI5EpheZ21mPDV8zkModbUO8JTMRI6w11CpW9zUE
wbIpnQMNprEyaoyOrxuH5t5SnfnPpiS3zjlv0GdfkQKBgQDe5xhKFtkarsJNWmjV
yWS1BA596DyUtSTvEg2f1KUOD4dmH3u1PyU5ZwqRzRGFSerf97IzpTTWKjzEVJPi
qQe42Af4mz2GqYgvMh/K+SgWYxoYqPN3R9qmbHTwRKAjwBSc3nCWsOn6wcevS69b
WG5GWk8/MmU5vUZOnTvWD53FcQKBgQC1+FdtnpYVWOkrqyZxieo/N3vIKJz73uMh
OuBBPmGRzYGKE8h9AiKCtHC1RQAdlGBT3nC/lAn+d4sZ/M9Ur2sGb+nNvrmrBQw0
qhU7nurOkfTqMjuvD59eejVvk2jXjY60jspbyYm8qAQFY+zAaPwAFdLCkwlagNi6
7BGstvmTkwKBgQCRIaiX/N5o2Cac1OPzZsiSb8y7v+1J6dPdcUS7r2m0iPngzVjv
vuiOwn+IRRxGS8WJBC7cH5ISa7fbITKU3vevK8Gs5e8ecd3A1QMMVkP6p5YDPmYf
YQKFX5KYKiaWgGcraE2oYBJIecl5Ym8Pq7lJR13XyQlNmeZgI1IlY0+XkQKBgA2J
6JdTUT9NWivRlA6mgDMr4Z3Gx8dFkgiK5Nx107SRYa3wQt5qJj8rRad29sc8nt4e
kqzuSsAQDN1mHdbjJkdYVEDmi9HZkkrozKOe80FjQqGaEy63LthMp2Uhxo8jDRcJ
+KxTllfe+E2eXaMDLJylAwVPA0ckhvuBTN9YzcDZAoGAQpJa+HFXpH5sjFiZ8Xfm
OYhyUF+7sp8pudiRRB+2HDECe0y/EuR0IMURInDzmcrRNDp9dRw1qoGlrSSg1Pk/
nh0b3oBOx2QA6UYyprvOho2Wt/bbiyIB71xmHM1b7dn1gGpoII2/12LonNN9YgWz
/MG5vPw+D2SjQ1lPZJxRGiQ=
-----END PRIVATE KEY-----";

const TEST_OIDC_N: &str = "nnGgK-WpdntAJtZEOyNXGMHyu92oRqsNZ9P69WS9b9lC9gKDomUMQjUm1B0J90twiRVLpCNA9imPcnj5X2N6LUse6qQQ3xO7aYZpbBKHV3kbXLlvGV3HwibFwNZWQMoRLNfmdUv2Rg5Tl-n_PQoiZI6xS7VPVqwdtpoSy657-3wTsXPqcD7sorbyAjpkbi4XttZz8bYLkxCKuytqcBzuSbG5Du6fID15zfsNSYltsCSlbuZAeDxWg8x6h6hnlAc2bqX0j4l8-mNqE0WkZ4oUQ0p56WD1SmO7tXh8Ino73PF_giB8wa1pvwLdDm_RyY75WF_YYsL61xbmPcqh8OFC4w";
const TEST_OIDC_E: &str = "AQAB";

struct Response {
    status: StatusCode,
    headers: HeaderMap,
    bytes: Vec<u8>,
}

impl Response {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.bytes).unwrap_or_else(|error| {
            panic!(
                "not json ({error}): {}",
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

    fn cookie(&self) -> String {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find_map(|value| value.split(';').next())
            .unwrap_or_default()
            .trim()
            .to_string()
    }
}

fn make_app(state: AppState) -> Router {
    router(state)
}

async fn send_headers(
    app: &Router,
    method: Method,
    uri: &str,
    auth: Option<&str>,
    cookie: Option<&str>,
    body: Option<Value>,
) -> Response {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = auth {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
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

async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> Response {
    send_headers(app, method, uri, token, None, body).await
}

async fn get(app: &Router, uri: &str, token: &str) -> Response {
    send(app, Method::GET, uri, Some(token), None).await
}

async fn post(app: &Router, uri: &str, token: &str, body: Value) -> Response {
    send(app, Method::POST, uri, Some(token), Some(body)).await
}

async fn create_project(app: &Router, token: &str, name: &str) -> String {
    let response = post(app, "/v1/projects", token, json!({ "name": name })).await;
    assert_eq!(response.status, StatusCode::CREATED, "{}", response.text());
    response.json()["data"]["id"].as_str().unwrap().to_string()
}

fn state_with(config: ApiConfig) -> AppState {
    let store = Store::open_in_memory().unwrap();
    store.bootstrap_admin(ADMIN_ONE).unwrap();
    AppState::new(store, config)
}

#[tokio::test]
async fn multi_user_accounts_login_sessions_and_logout() {
    let config = ApiConfig {
        require_verified_domains: false,
        max_login_attempts_per_minute: 3,
        ..Default::default()
    };
    let state = state_with(config);
    state.store.bootstrap_admin(ADMIN_TWO).unwrap();
    let app = make_app(state);
    let project = create_project(&app, ADMIN_ONE, "Login Project").await;

    let health = send(&app, Method::GET, "/health", None, None).await;
    assert_eq!(health.json()["oidc_enabled"], false);

    // Owners create users; validation, duplicates and role boundaries apply.
    let created = post(
        &app,
        "/v1/users",
        ADMIN_ONE,
        json!({
            "email": "Alice@Example.test",
            "password": "correct-horse-battery",
            "role": "member",
            "project_id": project
        }),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let created_value = created.json();
    assert_eq!(created_value["data"]["email"], "alice@example.test");
    assert_eq!(created_value["data"]["role"], "member");
    assert!(created_value["data"]["password_hash"].is_null());
    let user_id = created_value["data"]["id"].as_str().unwrap().to_string();

    let duplicate = post(
        &app,
        "/v1/users",
        ADMIN_ONE,
        json!({
            "email": "alice@example.test",
            "password": "correct-horse-battery",
            "role": "member"
        }),
    )
    .await;
    assert_eq!(duplicate.status, StatusCode::CONFLICT);

    let weak_password = post(
        &app,
        "/v1/users",
        ADMIN_ONE,
        json!({
            "email": "weak@example.test",
            "password": "short",
            "role": "member"
        }),
    )
    .await;
    assert_eq!(weak_password.status, StatusCode::UNPROCESSABLE_ENTITY);
    let bad_email = post(
        &app,
        "/v1/users",
        ADMIN_ONE,
        json!({
            "email": "not-an-email",
            "password": "correct-horse-battery",
            "role": "member"
        }),
    )
    .await;
    assert_eq!(bad_email.status, StatusCode::UNPROCESSABLE_ENTITY);

    let users = get(&app, "/v1/users", ADMIN_ONE).await;
    assert_eq!(users.status, StatusCode::OK);
    let list: ApiEnvelope<Vec<ApiUser>> = serde_json::from_slice(&users.bytes).unwrap();
    assert_eq!(list.data.len(), 1);
    assert_eq!(list.data[0].id, user_id);

    // Another organization cannot see or create in this organization.
    let cross_users = get(&app, "/v1/users", ADMIN_TWO).await;
    let cross_list: ApiEnvelope<Vec<ApiUser>> = serde_json::from_slice(&cross_users.bytes).unwrap();
    assert!(cross_list.data.is_empty());

    // Owner creates a project-scoped owner token; member tokens cannot manage users.
    let token_response = post(
        &app,
        "/v1/tokens",
        ADMIN_ONE,
        json!({ "role": "member", "project_id": project }),
    )
    .await;
    let member_token = token_response.json()["data"]["token"]
        .as_str()
        .unwrap()
        .to_string();
    let denied = post(
        &app,
        "/v1/users",
        &member_token,
        json!({
            "email": "denied@example.test",
            "password": "correct-horse-battery",
            "role": "member"
        }),
    )
    .await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);
    assert_eq!(
        get(&app, "/v1/users", &member_token).await.status,
        StatusCode::FORBIDDEN
    );

    // Login validation and generic failures.
    let wrong = post(
        &app,
        "/v1/auth/login",
        "",
        json!({ "email": "alice@example.test", "password": "wrong-password-123" }),
    )
    .await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert_eq!(wrong.error_type(), "auth");

    // Fill the 3-attempt window for this email; the next request is limited.
    for _ in 0..2 {
        let wrong_again = post(
            &app,
            "/v1/auth/login",
            "",
            json!({ "email": "alice@example.test", "password": "wrong-password-123" }),
        )
        .await;
        assert_eq!(wrong_again.status, StatusCode::UNAUTHORIZED);
    }
    let rate_limited = post(
        &app,
        "/v1/auth/login",
        "",
        json!({ "email": "alice@example.test", "password": "wrong-password-123" }),
    )
    .await;
    assert_eq!(rate_limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(rate_limited.error_type(), "limit_exceeded");

    // Use a fresh email/user for the successful cookie flow (avoid the limit).
    let created_bob = post(
        &app,
        "/v1/users",
        ADMIN_ONE,
        json!({
            "email": "bob@example.test",
            "password": "another-strong-password",
            "role": "owner"
        }),
    )
    .await;
    assert_eq!(created_bob.status, StatusCode::CREATED);
    let bob_id = created_bob.json()["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let login = post(
        &app,
        "/v1/auth/login",
        "",
        json!({ "email": "BOB@example.test", "password": "another-strong-password" }),
    )
    .await;
    assert_eq!(login.status, StatusCode::OK, "{}", login.text());
    let cookie = login.cookie();
    assert!(cookie.starts_with("rss_session=rss_ses_"), "{cookie}");
    let set_cookie = login
        .headers
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Lax"));
    assert!(!set_cookie.contains("Secure"));
    let login_value = login.json();
    assert_eq!(login_value["data"]["auth"]["auth_kind"], "session");
    assert_eq!(login_value["data"]["auth"]["email"], "bob@example.test");
    assert_eq!(login_value["data"]["auth"]["role"], "owner");

    // Cookie authenticates normal endpoints and /auth/me.
    let me = send_headers(&app, Method::GET, "/v1/auth/me", None, Some(&cookie), None).await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(me.json()["data"]["email"], "bob@example.test");
    let projects = send_headers(&app, Method::GET, "/v1/projects", None, Some(&cookie), None).await;
    assert_eq!(projects.status, StatusCode::OK);
    let created_by_cookie = send_headers(
        &app,
        Method::POST,
        "/v1/projects",
        None,
        Some(&cookie),
        Some(json!({ "name": "Session Project" })),
    )
    .await;
    assert_eq!(created_by_cookie.status, StatusCode::CREATED);

    // An invalid Authorization header takes precedence over a valid cookie.
    let bad_bearer = send_headers(
        &app,
        Method::GET,
        "/v1/auth/me",
        Some("invalid-token"),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(bad_bearer.status, StatusCode::UNAUTHORIZED);

    // A session cannot disable its own account.
    let self_disable = send_headers(
        &app,
        Method::POST,
        &format!("/v1/users/{bob_id}/disable"),
        None,
        Some(&cookie),
        Some(json!({})),
    )
    .await;
    assert_eq!(self_disable.status, StatusCode::FORBIDDEN);

    // Logout clears the cookie and invalidates the session.
    let logout = send_headers(
        &app,
        Method::POST,
        "/v1/auth/logout",
        None,
        Some(&cookie),
        Some(json!({})),
    )
    .await;
    assert_eq!(logout.status, StatusCode::OK);
    assert!(logout
        .headers
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("Max-Age=0"));
    let after_logout =
        send_headers(&app, Method::GET, "/v1/auth/me", None, Some(&cookie), None).await;
    assert_eq!(after_logout.status, StatusCode::UNAUTHORIZED);

    // Login again and verify owner can disable the user, invalidating sessions.
    let login2 = post(
        &app,
        "/v1/auth/login",
        "",
        json!({ "email": "bob@example.test", "password": "another-strong-password" }),
    )
    .await;
    assert_eq!(login2.status, StatusCode::OK);
    let bob_cookie = login2.cookie();
    let disabled = post(
        &app,
        &format!("/v1/users/{bob_id}/disable"),
        ADMIN_ONE,
        json!({}),
    )
    .await;
    assert_eq!(disabled.status, StatusCode::OK);
    assert_eq!(disabled.json()["data"]["active"], false);
    let after_disable = send_headers(
        &app,
        Method::GET,
        "/v1/auth/me",
        None,
        Some(&bob_cookie),
        None,
    )
    .await;
    assert_eq!(after_disable.status, StatusCode::UNAUTHORIZED);
    let login_disabled = post(
        &app,
        "/v1/auth/login",
        "",
        json!({ "email": "bob@example.test", "password": "another-strong-password" }),
    )
    .await;
    assert_eq!(login_disabled.status, StatusCode::UNAUTHORIZED);

    // Secure cookie flag when configured.
    let secure_state = state_with(ApiConfig {
        require_verified_domains: false,
        cookie_secure: true,
        ..Default::default()
    });
    let secure_app = make_app(secure_state);
    let secure_user = post(
        &secure_app,
        "/v1/users",
        ADMIN_ONE,
        json!({
            "email": "secure@example.test",
            "password": "secure-password-123",
            "role": "member"
        }),
    )
    .await;
    assert_eq!(secure_user.status, StatusCode::CREATED);
    let secure_login = post(
        &secure_app,
        "/v1/auth/login",
        "",
        json!({ "email": "secure@example.test", "password": "secure-password-123" }),
    )
    .await;
    assert_eq!(secure_login.status, StatusCode::OK);
    let cookie_header = secure_login
        .headers
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(cookie_header.contains("; Secure"));

    // Role/scope restrictions on user creation for project-scoped owners.
    let scoped_owner = post(
        &app,
        "/v1/tokens",
        ADMIN_ONE,
        json!({ "role": "owner", "project_id": project }),
    )
    .await;
    let scoped_owner_token = scoped_owner.json()["data"]["token"]
        .as_str()
        .unwrap()
        .to_string();
    let owner_in_scope = post(
        &app,
        "/v1/users",
        &scoped_owner_token,
        json!({
            "email": "scoped@example.test",
            "password": "correct-horse-battery",
            "role": "member",
            "project_id": project
        }),
    )
    .await;
    assert_eq!(owner_in_scope.status, StatusCode::CREATED);
    let owner_global_denied = post(
        &app,
        "/v1/users",
        &scoped_owner_token,
        json!({
            "email": "global@example.test",
            "password": "correct-horse-battery",
            "role": "member"
        }),
    )
    .await;
    assert_eq!(owner_global_denied.status, StatusCode::FORBIDDEN);
    let owner_role_denied = post(
        &app,
        "/v1/users",
        &scoped_owner_token,
        json!({
            "email": "owner2@example.test",
            "password": "correct-horse-battery",
            "role": "owner",
            "project_id": project
        }),
    )
    .await;
    assert_eq!(owner_role_denied.status, StatusCode::FORBIDDEN);

    let audit = get(&app, "/v1/audit?limit=100", ADMIN_ONE).await;
    assert!(audit.text().contains("auth.login"));
    assert!(audit.text().contains("user.create"));
    assert!(audit.text().contains("user.disable"));
    assert!(!audit.text().contains("another-strong-password"));
}

async fn start_dns_mock() -> (SocketAddr, Arc<Mutex<Option<String>>>) {
    use tokio::net::UdpSocket;
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let txt = Arc::new(Mutex::new(None::<String>));
    let txt_clone = txt.clone();
    tokio::spawn(async move {
        let mut buffer = [0u8; 2048];
        loop {
            let Ok((len, peer)) = socket.recv_from(&mut buffer).await else {
                break;
            };
            if len < 12 {
                continue;
            }
            let id = [buffer[0], buffer[1]];
            let mut offset = 12usize;
            let mut labels = Vec::new();
            while offset < len {
                let length = buffer[offset] as usize;
                offset += 1;
                if length == 0 {
                    break;
                }
                if offset + length > len {
                    break;
                }
                labels.push(String::from_utf8_lossy(&buffer[offset..offset + length]).to_string());
                offset += length;
            }
            let question_end = (offset + 4).min(len);
            let query_name = labels.join(".").to_ascii_lowercase();
            let value = txt_clone.lock().unwrap().clone();
            let mut response = Vec::new();
            response.extend_from_slice(&id);
            if query_name == "_rss-verification.example.test" {
                let Some(value) = value else {
                    continue;
                };
                response.extend_from_slice(&0x8180u16.to_be_bytes());
                response.extend_from_slice(&1u16.to_be_bytes());
                response.extend_from_slice(&1u16.to_be_bytes());
                response.extend_from_slice(&0u16.to_be_bytes());
                response.extend_from_slice(&0u16.to_be_bytes());
                response.extend_from_slice(&buffer[12..question_end]);
                response.extend_from_slice(&0xC00Cu16.to_be_bytes());
                response.extend_from_slice(&16u16.to_be_bytes());
                response.extend_from_slice(&1u16.to_be_bytes());
                response.extend_from_slice(&60u32.to_be_bytes());
                let bytes = value.as_bytes();
                response.extend_from_slice(&((bytes.len() + 1) as u16).to_be_bytes());
                response.push(bytes.len() as u8);
                response.extend_from_slice(bytes);
            } else {
                response.extend_from_slice(&0x8183u16.to_be_bytes());
                response.extend_from_slice(&1u16.to_be_bytes());
                response.extend_from_slice(&0u16.to_be_bytes());
                response.extend_from_slice(&0u16.to_be_bytes());
                response.extend_from_slice(&0u16.to_be_bytes());
                response.extend_from_slice(&buffer[12..question_end]);
            }
            let _ = socket.send_to(&response, peer).await;
        }
    });
    (addr, txt)
}

#[tokio::test]
async fn domain_verification_dns_enforcement_and_audit() {
    let (dns_addr, txt) = start_dns_mock().await;
    let state = state_with(ApiConfig {
        require_verified_domains: true,
        dns_server: Some(dns_addr),
        dns_timeout_seconds: 2,
        ..Default::default()
    });
    let app = make_app(state);
    let project = create_project(&app, ADMIN_ONE, "Verified Project").await;
    let other_project = create_project(&app, ADMIN_ONE, "Other Project").await;

    // Unverified target is rejected before any scan job is created.
    let denied = post(
        &app,
        "/v1/scans",
        ADMIN_ONE,
        json!({
            "project_id": project,
            "target_url": "https://example.test/",
            "authorized": true
        }),
    )
    .await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);
    assert_eq!(denied.error_type(), "forbidden");
    assert!(denied.text().contains("not verified"));

    // Invalid domains are rejected.
    for domain in [
        "127.0.0.1",
        "localhost",
        "-bad.example.test",
        "bad..example.test",
        "a_b.test",
    ] {
        let response = post(
            &app,
            &format!("/v1/projects/{project}/domains"),
            ADMIN_ONE,
            json!({ "domain": domain }),
        )
        .await;
        assert_eq!(
            response.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "domain {domain:?} should be rejected"
        );
    }

    // Create challenge (domain normalized, token returned).
    let challenge = post(
        &app,
        &format!("/v1/projects/{project}/domains"),
        ADMIN_ONE,
        json!({ "domain": "Example.TEST." }),
    )
    .await;
    assert_eq!(
        challenge.status,
        StatusCode::CREATED,
        "{}",
        challenge.text()
    );
    let domain: ApiDomain = serde_json::from_value(challenge.json()["data"].clone()).unwrap();
    assert_eq!(domain.domain, "example.test");
    assert_eq!(domain.challenge_name, "_rss-verification.example.test");
    assert!(domain
        .txt_value
        .starts_with("rss-domain-verification=rss_verify_"));
    assert!(!domain.verified);

    // Verification before the TXT record exists is a conflict.
    let not_yet = post(
        &app,
        &format!("/v1/projects/{project}/domains/example.test/verify"),
        ADMIN_ONE,
        json!({}),
    )
    .await;
    assert_eq!(not_yet.status, StatusCode::CONFLICT);

    // Publish the exact TXT value and verify.
    *txt.lock().unwrap() = Some(domain.txt_value.clone());
    let verified = post(
        &app,
        &format!("/v1/projects/{project}/domains/example.test/verify"),
        ADMIN_ONE,
        json!({}),
    )
    .await;
    assert_eq!(verified.status, StatusCode::OK, "{}", verified.text());
    assert_eq!(verified.json()["data"]["verified"], true);
    assert!(verified.json()["data"]["verified_at"].is_string());

    // Verified idempotently without DNS (even if TXT is removed).
    *txt.lock().unwrap() = None;
    let still = post(
        &app,
        &format!("/v1/projects/{project}/domains/example.test/verify"),
        ADMIN_ONE,
        json!({}),
    )
    .await;
    assert_eq!(still.status, StatusCode::OK);
    assert_eq!(still.json()["data"]["verified"], true);

    let listed = get(&app, &format!("/v1/projects/{project}/domains"), ADMIN_ONE).await;
    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(listed.json()["data"].as_array().unwrap().len(), 1);

    // Root and subdomains are allowed; lookalikes, raw IPs and other projects are not.
    for target in [
        "https://example.test/",
        "https://api.example.test/path",
        "https://deep.api.example.test/",
    ] {
        let created = post(
            &app,
            "/v1/scans",
            ADMIN_ONE,
            json!({
                "project_id": project,
                "target_url": target,
                "authorized": true
            }),
        )
        .await;
        assert_eq!(
            created.status,
            StatusCode::CREATED,
            "target {target}: {}",
            created.text()
        );
        let scan_id = created.json()["data"]["id"].as_str().unwrap().to_string();
        let cancel = post(
            &app,
            &format!("/v1/scans/{scan_id}/cancel"),
            ADMIN_ONE,
            json!({}),
        )
        .await;
        assert_eq!(cancel.status, StatusCode::OK);
    }
    for target in [
        "https://evilexample.test/",
        "https://example.test.evil.test/",
        "https://127.0.0.1/",
    ] {
        let denied = post(
            &app,
            "/v1/scans",
            ADMIN_ONE,
            json!({
                "project_id": project,
                "target_url": target,
                "authorized": true
            }),
        )
        .await;
        assert_eq!(denied.status, StatusCode::FORBIDDEN, "target {target}");
    }
    let other_denied = post(
        &app,
        "/v1/scans",
        ADMIN_ONE,
        json!({
            "project_id": other_project,
            "target_url": "https://example.test/",
            "authorized": true
        }),
    )
    .await;
    assert_eq!(other_denied.status, StatusCode::FORBIDDEN);

    // Members and project-scoped tokens have restricted domain administration.
    let (member, _) = {
        let created = post(
            &app,
            "/v1/tokens",
            ADMIN_ONE,
            json!({ "role": "member", "project_id": project }),
        )
        .await;
        let token = created.json()["data"]["token"]
            .as_str()
            .unwrap()
            .to_string();
        (token, ())
    };
    assert_eq!(
        post(
            &app,
            &format!("/v1/projects/{project}/domains"),
            &member,
            json!({ "domain": "member.test" })
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    let scoped_owner = post(
        &app,
        "/v1/tokens",
        ADMIN_ONE,
        json!({ "role": "owner", "project_id": project }),
    )
    .await;
    let scoped_owner_token = scoped_owner.json()["data"]["token"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        post(
            &app,
            &format!("/v1/projects/{other_project}/domains"),
            &scoped_owner_token,
            json!({ "domain": "scope.test" })
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );

    // Delete removes the challenge and re-enables enforcement.
    let deleted = send(
        &app,
        Method::DELETE,
        &format!("/v1/projects/{project}/domains/example.test"),
        Some(ADMIN_ONE),
        None,
    )
    .await;
    assert_eq!(deleted.status, StatusCode::OK);
    let denied_again = post(
        &app,
        "/v1/scans",
        ADMIN_ONE,
        json!({
            "project_id": project,
            "target_url": "https://example.test/",
            "authorized": true
        }),
    )
    .await;
    assert_eq!(denied_again.status, StatusCode::FORBIDDEN);

    let audit = get(&app, "/v1/audit?limit=100", ADMIN_ONE).await;
    for action in ["domain.challenge", "domain.verified", "domain.delete"] {
        assert!(
            audit.text().contains(action),
            "missing audit action {action}"
        );
    }
}

#[derive(Default)]
struct OidcMockState {
    nonce: String,
    email: String,
    subject: String,
    email_verified: bool,
    fail_token: bool,
    last_form: Option<HashMap<String, String>>,
}

#[derive(Clone)]
struct OidcMock {
    state: Arc<Mutex<OidcMockState>>,
    issuer: String,
}

async fn mock_discovery(AxumState(mock): AxumState<OidcMock>) -> Json<Value> {
    Json(json!({
        "issuer": mock.issuer,
        "authorization_endpoint": format!("{}/authorize", mock.issuer),
        "token_endpoint": format!("{}/token", mock.issuer),
        "jwks_uri": format!("{}/jwks", mock.issuer)
    }))
}

async fn mock_jwks() -> Json<Value> {
    Json(json!({
        "keys": [{
            "kty": "RSA",
            "kid": "test-key",
            "alg": "RS256",
            "use": "sig",
            "n": TEST_OIDC_N,
            "e": TEST_OIDC_E
        }]
    }))
}

async fn mock_token(AxumState(mock): AxumState<OidcMock>, body: String) -> AxumResponse {
    let form: HashMap<String, String> = url::form_urlencoded::parse(body.as_bytes())
        .into_owned()
        .collect();
    let mut state = mock.state.lock().unwrap();
    state.last_form = Some(form.clone());
    if state.fail_token
        || form.get("grant_type").map(String::as_str) != Some("authorization_code")
        || form.get("code").map(String::as_str) != Some("test-code")
        || form
            .get("code_verifier")
            .map(|value| value.is_empty())
            .unwrap_or(true)
        || form.get("client_secret").map(String::as_str) != Some("oidc-client-secret")
    {
        return (StatusCode::BAD_REQUEST, "invalid grant").into_response();
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let claims = json!({
        "iss": mock.issuer,
        "sub": state.subject,
        "aud": "rss-test-client",
        "email": state.email,
        "email_verified": state.email_verified,
        "nonce": state.nonce,
        "iat": now,
        "exp": now + 300
    });
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("test-key".into());
    let key = EncodingKey::from_rsa_pem(TEST_OIDC_KEY.as_bytes()).unwrap();
    let id_token = encode(&header, &claims, &key).unwrap();
    Json(json!({
        "id_token": id_token,
        "token_type": "Bearer",
        "expires_in": 300
    }))
    .into_response()
}

async fn start_oidc_mock() -> (OidcMock, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let issuer = format!("http://{addr}");
    let mock = OidcMock {
        state: Arc::new(Mutex::new(OidcMockState::default())),
        issuer: issuer.clone(),
    };
    let app = Router::new()
        .route(
            "/.well-known/openid-configuration",
            axum_get(mock_discovery),
        )
        .route("/jwks", axum_get(mock_jwks))
        .route("/token", axum_post(mock_token))
        .with_state(mock.clone());
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (mock, task)
}

fn oidc_config(issuer: String, auto_provision: bool) -> OidcConfig {
    OidcConfig {
        issuer,
        client_id: "rss-test-client".into(),
        client_secret: "oidc-client-secret".into(),
        redirect_uri: "http://127.0.0.1:8080/v1/auth/oidc/callback".into(),
        auto_provision,
        default_role: Role::Member,
        allowed_email_domains: vec!["example.test".into()],
    }
}

async fn start_oidc_login(app: &Router) -> (String, String, String) {
    let response = send(app, Method::GET, "/v1/auth/oidc/start", None, None).await;
    assert_eq!(response.status, StatusCode::FOUND, "{}", response.text());
    let location = response
        .headers
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let url = url::Url::parse(&location).unwrap();
    let params: HashMap<String, String> = url.query_pairs().into_owned().collect();
    assert_eq!(
        params.get("response_type").map(String::as_str),
        Some("code")
    );
    assert_eq!(
        params.get("client_id").map(String::as_str),
        Some("rss-test-client")
    );
    assert_eq!(
        params.get("redirect_uri").map(String::as_str),
        Some("http://127.0.0.1:8080/v1/auth/oidc/callback")
    );
    assert_eq!(
        params.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );
    assert!(params.get("scope").unwrap().contains("openid"));
    assert!(!params.get("code_challenge").unwrap().is_empty());
    (
        params.get("state").unwrap().clone(),
        params.get("nonce").unwrap().clone(),
        location,
    )
}

async fn oidc_callback_response(app: &Router, state_token: &str, code: &str) -> Response {
    send(
        app,
        Method::GET,
        &format!("/v1/auth/oidc/callback?code={code}&state={state_token}"),
        None,
        None,
    )
    .await
}

#[tokio::test]
async fn oidc_sso_flow_jit_linking_and_failure_modes() {
    let (mock, task) = start_oidc_mock().await;
    let config = ApiConfig {
        require_verified_domains: false,
        oidc: Some(oidc_config(mock.issuer.clone(), true)),
        ..Default::default()
    };
    let state = state_with(config);
    let app = make_app(state);

    let health = send(&app, Method::GET, "/health", None, None).await;
    assert_eq!(health.json()["oidc_enabled"], true);

    // Invalid state fails without consuming a valid flow.
    let invalid = oidc_callback_response(&app, "unknown-state", "test-code").await;
    assert_eq!(invalid.status, StatusCode::UNPROCESSABLE_ENTITY);

    let (state_token, nonce, authorization_url) = start_oidc_login(&app).await;
    assert!(authorization_url.starts_with(&format!("{}/authorize?", mock.issuer)));
    {
        let mut mock_state = mock.state.lock().unwrap();
        mock_state.nonce = nonce.clone();
        mock_state.email = "Alice@Example.test".into();
        mock_state.subject = "subject-alice".into();
        mock_state.email_verified = true;
        mock_state.fail_token = false;
    }

    let callback = oidc_callback_response(&app, &state_token, "test-code").await;
    assert_eq!(
        callback.status,
        StatusCode::SEE_OTHER,
        "{}",
        callback.text()
    );
    assert_eq!(callback.headers.get(header::LOCATION).unwrap(), "/ui");
    let cookie = callback.cookie();
    assert!(cookie.starts_with("rss_session=rss_ses_"), "{cookie}");

    // Token exchange used the back-channel code verifier and client secret.
    {
        let mock_state = mock.state.lock().unwrap();
        let form = mock_state.last_form.as_ref().unwrap();
        assert_eq!(
            form.get("client_id").map(String::as_str),
            Some("rss-test-client")
        );
        assert_eq!(
            form.get("redirect_uri").map(String::as_str),
            Some("http://127.0.0.1:8080/v1/auth/oidc/callback")
        );
        assert!(!form.get("code_verifier").unwrap().is_empty());
    }

    let me = send_headers(&app, Method::GET, "/v1/auth/me", None, Some(&cookie), None).await;
    assert_eq!(me.status, StatusCode::OK);
    let me_value = me.json();
    assert_eq!(me_value["data"]["auth_kind"], "session");
    assert_eq!(me_value["data"]["email"], "alice@example.test");
    assert_eq!(me_value["data"]["role"], "member");

    // Auto-provisioned user is visible to the owner and can use scoped endpoints.
    let users = get(&app, "/v1/users", ADMIN_ONE).await;
    let users: ApiEnvelope<Vec<ApiUser>> = serde_json::from_slice(&users.bytes).unwrap();
    assert_eq!(users.data.len(), 1);
    assert_eq!(users.data[0].email, "alice@example.test");
    assert_eq!(
        send_headers(&app, Method::GET, "/v1/projects", None, Some(&cookie), None)
            .await
            .status,
        StatusCode::OK
    );

    // A second login reuses the same linked user.
    let (state_token, nonce, _) = start_oidc_login(&app).await;
    {
        let mut mock_state = mock.state.lock().unwrap();
        mock_state.nonce = nonce;
        mock_state.email = "alice+new@example.test".into();
    }
    let second = oidc_callback_response(&app, &state_token, "test-code").await;
    assert_eq!(second.status, StatusCode::SEE_OTHER);
    let users = get(&app, "/v1/users", ADMIN_ONE).await;
    let users: ApiEnvelope<Vec<ApiUser>> = serde_json::from_slice(&users.bytes).unwrap();
    assert_eq!(
        users.data.len(),
        1,
        "OIDC identity must link to existing user"
    );

    // State is single-use.
    let replay = oidc_callback_response(&app, &state_token, "test-code").await;
    assert_eq!(replay.status, StatusCode::UNPROCESSABLE_ENTITY);

    // Email-verified=false is rejected.
    let (state_token, nonce, _) = start_oidc_login(&app).await;
    {
        let mut mock_state = mock.state.lock().unwrap();
        mock_state.nonce = nonce;
        mock_state.email = "unverified@example.test".into();
        mock_state.subject = "subject-unverified".into();
        mock_state.email_verified = false;
    }
    let rejected = oidc_callback_response(&app, &state_token, "test-code").await;
    assert_eq!(rejected.status, StatusCode::UNAUTHORIZED);

    // Wrong nonce is rejected.
    let (state_token, _nonce, _) = start_oidc_login(&app).await;
    {
        let mut mock_state = mock.state.lock().unwrap();
        mock_state.nonce = "wrong-nonce".into();
        mock_state.email = "nonce@example.test".into();
        mock_state.subject = "subject-nonce".into();
        mock_state.email_verified = true;
    }
    let rejected = oidc_callback_response(&app, &state_token, "test-code").await;
    assert_eq!(rejected.status, StatusCode::UNAUTHORIZED);

    // Token endpoint failure is mapped to unauthorized.
    let (state_token, nonce, _) = start_oidc_login(&app).await;
    {
        let mut mock_state = mock.state.lock().unwrap();
        mock_state.nonce = nonce;
        mock_state.fail_token = true;
    }
    let rejected = oidc_callback_response(&app, &state_token, "test-code").await;
    assert_eq!(rejected.status, StatusCode::UNAUTHORIZED);
    mock.state.lock().unwrap().fail_token = false;

    // Disallowed email domain is rejected before provisioning.
    let (state_token, nonce, _) = start_oidc_login(&app).await;
    {
        let mut mock_state = mock.state.lock().unwrap();
        mock_state.nonce = nonce;
        mock_state.email = "user@other.test".into();
        mock_state.subject = "subject-other".into();
        mock_state.email_verified = true;
    }
    let rejected = oidc_callback_response(&app, &state_token, "test-code").await;
    assert_eq!(rejected.status, StatusCode::FORBIDDEN);

    // Existing invited user is linked by verified email identity.
    let invited = post(
        &app,
        "/v1/users",
        ADMIN_ONE,
        json!({
            "email": "invited@example.test",
            "password": "invited-password-123",
            "role": "member"
        }),
    )
    .await;
    assert_eq!(invited.status, StatusCode::CREATED);
    let (state_token, nonce, _) = start_oidc_login(&app).await;
    {
        let mut mock_state = mock.state.lock().unwrap();
        mock_state.nonce = nonce;
        mock_state.email = "invited@example.test".into();
        mock_state.subject = "subject-invited".into();
        mock_state.email_verified = true;
    }
    let linked = oidc_callback_response(&app, &state_token, "test-code").await;
    assert_eq!(linked.status, StatusCode::SEE_OTHER, "{}", linked.text());

    // Auto-provision disabled: unknown identity is rejected.
    let strict_state = state_with(ApiConfig {
        require_verified_domains: false,
        oidc: Some(oidc_config(mock.issuer.clone(), false)),
        ..Default::default()
    });
    let strict_app = make_app(strict_state);
    let (state_token, nonce, _) = start_oidc_login(&strict_app).await;
    {
        let mut mock_state = mock.state.lock().unwrap();
        mock_state.nonce = nonce;
        mock_state.email = "unknown@example.test".into();
        mock_state.subject = "subject-unknown".into();
        mock_state.email_verified = true;
    }
    let rejected = oidc_callback_response(&strict_app, &state_token, "test-code").await;
    assert_eq!(rejected.status, StatusCode::FORBIDDEN);

    task.abort();
}

#[tokio::test]
async fn source_retrieval_retention_backup_and_encryption() {
    // Source retrieval authorization and audit.
    let state = state_with(ApiConfig {
        require_verified_domains: false,
        ..Default::default()
    });
    state.store.bootstrap_admin(ADMIN_TWO).unwrap();
    let app = make_app(state.clone());
    let project = create_project(&app, ADMIN_ONE, "Source Project").await;
    let enroll = post(
        &app,
        "/v1/agents/enroll",
        ADMIN_ONE,
        json!({ "project_id": project, "name": "source-agent" }),
    )
    .await;
    let agent_token = enroll.json()["data"]["token"].as_str().unwrap().to_string();
    let scan_id = "scan-source-test";
    let report = test_report(scan_id, &project);
    let imported = post(
        &app,
        "/v1/agent/scans/import",
        &agent_token,
        serde_json::to_value(&report).unwrap(),
    )
    .await;
    assert_eq!(imported.status, StatusCode::CREATED, "{}", imported.text());
    let upload = post(
        &app,
        &format!("/v1/agent/scans/{scan_id}/source"),
        &agent_token,
        json!({
            "explicit_opt_in": true,
            "files": [{ "path": "src/main.rs", "content": "fn main() {}" }]
        }),
    )
    .await;
    assert_eq!(upload.status, StatusCode::CREATED);

    let source = get(&app, &format!("/v1/scans/{scan_id}/source"), ADMIN_ONE).await;
    assert_eq!(source.status, StatusCode::OK, "{}", source.text());
    let value = source.json();
    assert_eq!(value["data"]["files"][0]["path"], "src/main.rs");
    assert_eq!(value["data"]["files"][0]["content"], "fn main() {}");
    assert!(value["data"]["uploaded_at"].is_string());

    let cross = get(&app, &format!("/v1/scans/{scan_id}/source"), ADMIN_TWO).await;
    assert_eq!(cross.status, StatusCode::NOT_FOUND);
    // Member tokens cannot retrieve source.
    let member = post(
        &app,
        "/v1/tokens",
        ADMIN_ONE,
        json!({ "role": "member", "project_id": project }),
    )
    .await;
    let member_token = member.json()["data"]["token"].as_str().unwrap().to_string();
    assert_eq!(
        get(&app, &format!("/v1/scans/{scan_id}/source"), &member_token)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    let audit = get(&app, "/v1/audit?limit=100", ADMIN_ONE).await;
    assert!(audit.text().contains("source.download"));
    assert!(!audit.text().contains("fn main()"));

    // Retention API: member forbidden, project-scoped owner forbidden, owner ok.
    assert_eq!(
        post(
            &app,
            "/v1/admin/retention",
            &member_token,
            json!({ "retention_days": 30 })
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    let scoped_owner = post(
        &app,
        "/v1/tokens",
        ADMIN_ONE,
        json!({ "role": "owner", "project_id": project }),
    )
    .await;
    let scoped_owner_token = scoped_owner.json()["data"]["token"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        post(
            &app,
            "/v1/admin/retention",
            &scoped_owner_token,
            json!({ "retention_days": 30 })
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    let retained = post(
        &app,
        "/v1/admin/retention",
        ADMIN_ONE,
        json!({ "retention_days": 30 }),
    )
    .await;
    assert_eq!(retained.status, StatusCode::OK, "{}", retained.text());
    assert_eq!(retained.json()["data"]["scans_deleted"], 0);
    assert_eq!(
        post(
            &app,
            "/v1/admin/retention",
            ADMIN_ONE,
            json!({ "retention_days": 0 })
        )
        .await
        .status,
        StatusCode::UNPROCESSABLE_ENTITY
    );

    // Direct retention purge removes old scans/findings/sources/audit but keeps projects.
    let purged = state
        .store
        .purge_older_than("2999-01-01T00:00:00Z")
        .unwrap();
    assert!(purged.scans_deleted >= 1);
    assert!(purged.findings_deleted >= 1);
    assert!(purged.source_uploads_deleted >= 1);
    assert!(purged.audit_events_deleted >= 1);
    let scan_after = get(&app, &format!("/v1/scans/{scan_id}"), ADMIN_ONE).await;
    assert_eq!(scan_after.status, StatusCode::NOT_FOUND);
    let projects_after = get(&app, "/v1/projects", ADMIN_ONE).await;
    assert_eq!(projects_after.status, StatusCode::OK);
    assert!(!projects_after.json()["data"].as_array().unwrap().is_empty());

    // Backup and encryption at rest.
    let dir = tempfile::tempdir().unwrap();
    let key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let wrong_key = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    let db_path = dir.path().join("encrypted.sqlite3");
    let backup_path = dir.path().join("backup.sqlite3");
    {
        let store = Store::open_encrypted(&db_path, key).unwrap();
        assert!(store.is_encrypted());
        let bootstrap = store.bootstrap_admin(ADMIN_ONE).unwrap();
        store
            .create_project_limited(&bootstrap.org_id, "Encrypted Project", None, 10)
            .unwrap();
        store.backup_to(&backup_path).unwrap();
        assert!(backup_path.exists());
        let conflict = store.backup_to(&backup_path).unwrap_err();
        assert!(matches!(conflict, rss_core::RssError::Conflict(_)));
    }
    // Plain open of an encrypted database fails, as does the wrong key.
    assert!(Store::open(&db_path).is_err());
    assert!(Store::open_encrypted(&db_path, wrong_key).is_err());
    assert!(Store::open_encrypted(&db_path, "not-a-key").is_err());
    {
        let store = Store::open_encrypted(&db_path, key).unwrap();
        let auth = store.authenticate_user(ADMIN_ONE).unwrap().unwrap();
        let projects = store.list_projects(&auth.org_id, None, 10, 0).unwrap().0;
        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0].name, "Encrypted Project");
    }
    // Backup preserves encryption and opens with the same key.
    assert!(Store::open(&backup_path).is_err());
    assert!(Store::open_encrypted(&backup_path, wrong_key).is_err());
    let backup = Store::open_encrypted(&backup_path, key).unwrap();
    let auth = backup.authenticate_user(ADMIN_ONE).unwrap().unwrap();
    assert_eq!(
        backup
            .list_projects(&auth.org_id, None, 10, 0)
            .unwrap()
            .0
            .len(),
        1
    );

    // Unencrypted backup also works.
    let plain_dir = tempfile::tempdir().unwrap();
    let plain_db = plain_dir.path().join("plain.sqlite3");
    let plain_backup = plain_dir.path().join("plain-backup.sqlite3");
    let store = Store::open(&plain_db).unwrap();
    assert!(!store.is_encrypted());
    store.bootstrap_admin(ADMIN_ONE).unwrap();
    store.backup_to(&plain_backup).unwrap();
    let reopened = Store::open(&plain_backup).unwrap();
    assert!(reopened.authenticate_user(ADMIN_ONE).unwrap().is_some());
}

fn test_report(scan_id: &str, _project_id: &str) -> rss_core::model::ScanReport {
    use rss_core::model::{
        Confidence, Evidence, Finding, FindingCategory, Location, ScanReport, ScanStatus,
        ScanSummary, Severity, ToolInfo,
    };
    let finding = Finding {
        id: "RSS-SOURCE-1".into(),
        rule_id: "rss.secret.test".into(),
        category: FindingCategory::Secret,
        severity: Severity::High,
        confidence: Confidence::High,
        title: "Hardcoded credential".into(),
        description: "A credential is embedded in source.".into(),
        location: Location::file("src/main.rs", Some(1)),
        evidence: Evidence::new("credential detected").with_snippet("raw snippet"),
        remediation: "Rotate the credential.".into(),
        references: vec![],
        status: FindingStatus::New,
        first_seen: "2026-01-01T00:00:00Z".into(),
        last_seen: "2026-01-01T00:00:00Z".into(),
        engine_version: "0.1.0".into(),
        rule_version: "1".into(),
    };
    ScanReport {
        schema_version: "1.0.0".into(),
        scan_id: scan_id.to_string(),
        tool: ToolInfo::default(),
        target: rss_core::context::ScanTarget::repository("/tmp/source-project"),
        status: ScanStatus::Completed,
        started_at: "2026-01-01T00:00:00Z".into(),
        completed_at: "2026-01-01T00:00:01Z".into(),
        duration_ms: 1000,
        engines: vec![],
        summary: ScanSummary::from_findings(std::slice::from_ref(&finding)),
        findings: vec![finding],
        diagnostics: vec![],
        dependencies: vec![],
        metadata: Default::default(),
        limitations: vec![],
    }
}
