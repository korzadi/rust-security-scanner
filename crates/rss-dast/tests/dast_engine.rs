//! Engine-level tests for the passive DAST engine using scripted HTTP clients
//! and resolvers. No real network traffic occurs; loopback-only fixtures are
//! covered separately in `testlab.rs`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use rss_core::cancel::CancellationToken;
use rss_core::config::Config;
use rss_core::context::{ScanContext, ScanRequest};
use rss_core::engine::{Engine, EngineOutput};
use rss_core::error::{Result, RssError};
use rss_dast::client::{FetchedResponse, HttpClient, TlsInfo};
use rss_dast::resolver::TargetResolver;
use rss_dast::DastEngine;

fn ip(octets: [u8; 4]) -> IpAddr {
    IpAddr::from(Ipv4Addr::from(octets))
}

fn response(url: &str, status: u16, headers: &[(&str, &str)], cookies: &[&str]) -> FetchedResponse {
    FetchedResponse {
        url: url.to_string(),
        status,
        headers: headers
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect(),
        set_cookie: cookies.iter().map(|value| value.to_string()).collect(),
        content_type: None,
        body_bytes_read: 128,
        body_truncated: false,
    }
}

fn secure_headers() -> Vec<(&'static str, &'static str)> {
    vec![
        ("Strict-Transport-Security", "max-age=63072000"),
        ("Content-Security-Policy", "default-src 'self'"),
        ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ]
}

#[derive(Default)]
struct MockHttpClient {
    responses: Mutex<HashMap<String, FetchedResponse>>,
    get_errors: Mutex<HashSet<String>>,
    tls: Mutex<HashMap<String, TlsInfo>>,
    tls_errors: Mutex<HashSet<String>>,
    requested: Mutex<Vec<(String, Option<IpAddr>)>>,
    tls_requested: Mutex<Vec<String>>,
    require_pinned: bool,
    on_request: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
}

impl MockHttpClient {
    fn with_response(self, url: &str, response: FetchedResponse) -> Self {
        self.responses
            .lock()
            .unwrap()
            .insert(url.to_string(), response);
        self
    }

    fn with_get_error(self, url: &str) -> Self {
        self.get_errors.lock().unwrap().insert(url.to_string());
        self
    }

    fn with_tls(self, host: &str, info: TlsInfo) -> Self {
        self.tls.lock().unwrap().insert(host.to_string(), info);
        self
    }

    fn with_tls_error(self, host: &str) -> Self {
        self.tls_errors.lock().unwrap().insert(host.to_string());
        self
    }

    fn urls(&self) -> Vec<String> {
        self.requested
            .lock()
            .unwrap()
            .iter()
            .map(|(url, _)| url.clone())
            .collect()
    }
}

#[async_trait]
impl HttpClient for MockHttpClient {
    async fn get(&self, url: &url::Url, pinned: Option<IpAddr>) -> Result<FetchedResponse> {
        if self.require_pinned && pinned.is_none() {
            panic!("engine must pin every request to a policy-approved address");
        }
        self.requested
            .lock()
            .unwrap()
            .push((url.to_string(), pinned));
        if let Some(hook) = self.on_request.lock().unwrap().as_ref() {
            hook();
        }
        if self.get_errors.lock().unwrap().contains(url.as_str()) {
            return Err(RssError::Network("connection refused".into()));
        }
        self.responses
            .lock()
            .unwrap()
            .get(url.as_str())
            .cloned()
            .ok_or_else(|| RssError::Network("no scripted response".into()))
    }

    async fn tls_info(&self, url: &url::Url, _pinned: Option<IpAddr>) -> Result<TlsInfo> {
        let host = url.host_str().unwrap_or_default().to_string();
        self.tls_requested.lock().unwrap().push(host.clone());
        if self.tls_errors.lock().unwrap().contains(&host) {
            return Err(RssError::Network("handshake failed".into()));
        }
        self.tls
            .lock()
            .unwrap()
            .get(&host)
            .cloned()
            .ok_or_else(|| RssError::Network("no scripted TLS info".into()))
    }
}

/// Resolver with per-call scripted resolutions for rebinding simulations.
#[derive(Default)]
struct ScriptedResolver {
    sequence: Mutex<HashMap<String, VecDeque<Result<Vec<IpAddr>>>>>,
}

impl ScriptedResolver {
    fn with_resolution(self, host: &str, addresses: &[IpAddr]) -> Self {
        self.push(host, Ok(addresses.to_vec()))
    }

    fn push(self, host: &str, outcome: Result<Vec<IpAddr>>) -> Self {
        self.sequence
            .lock()
            .unwrap()
            .entry(host.to_ascii_lowercase())
            .or_default()
            .push_back(outcome);
        self
    }
}

#[async_trait]
impl TargetResolver for ScriptedResolver {
    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>> {
        let mut queue = self.sequence.lock().unwrap();
        let key = host.trim_end_matches('.').to_ascii_lowercase();
        let entry = queue
            .get_mut(&key)
            .ok_or_else(|| RssError::Network(format!("no scripted resolution for '{key}'")))?;
        entry.pop_front().ok_or_else(|| {
            RssError::Network(format!("scripted resolutions exhausted for '{key}'"))
        })?
    }
}

fn dast_config(allow_private: bool) -> Config {
    let mut config = Config::default();
    config.dast.allow_private_targets = allow_private;
    config
}

fn engine_with(
    client: MockHttpClient,
    resolver: ScriptedResolver,
) -> (DastEngine, Arc<MockHttpClient>) {
    let client = Arc::new(client);
    let engine = DastEngine::with_parts(client.clone(), Arc::new(resolver));
    (engine, client)
}

async fn analyze(ctx: &ScanContext, engine: &DastEngine) -> Result<EngineOutput> {
    engine
        .analyze(ctx, &rss_core::engine::ScanInput::empty())
        .await
}

fn find_rule(output: &EngineOutput, rule_id: &str) -> bool {
    output.findings.iter().any(|f| f.rule_id == rule_id)
}

#[tokio::test]
async fn clean_https_target_produces_no_findings() {
    let client = MockHttpClient {
        require_pinned: true,
        ..MockHttpClient::default()
    }
    .with_response(
        "https://scan-target.test/",
        response("https://scan-target.test/", 200, &secure_headers(), &[]),
    )
    .with_tls(
        "scan-target.test",
        TlsInfo {
            negotiated_version: Some("TLSv1_3".into()),
            not_before: Some(0),
            not_after: Some(4_000_000_000),
            subject_common_name: Some("scan-target.test".into()),
        },
    );
    let resolver =
        ScriptedResolver::default().with_resolution("scan-target.test", &[ip([93, 184, 216, 34])]);
    let (engine, _client) = engine_with(client, resolver);
    let ctx = ScanContext::new(
        "scan-test",
        &ScanRequest::url("https://scan-target.test/").authorized(true),
        dast_config(false),
        CancellationToken::new(),
    )
    .unwrap();
    let output = analyze(&ctx, &engine).await.unwrap();
    assert!(
        output.findings.is_empty(),
        "unexpected: {:?}",
        output.findings
    );
    assert_eq!(
        output.metadata.get("dast.target_reachable").unwrap(),
        "true"
    );
    assert_eq!(
        output.metadata.get("dast.responses_inspected").unwrap(),
        "1"
    );
    assert_eq!(output.metadata.get("dast.tls_observations").unwrap(), "1");
}

#[tokio::test]
async fn missing_security_headers_produce_findings() {
    let client = MockHttpClient::default().with_response(
        "https://scan-target.test/",
        response("https://scan-target.test/", 200, &[], &[]),
    );
    let resolver =
        ScriptedResolver::default().with_resolution("scan-target.test", &[ip([93, 184, 216, 34])]);
    let (engine, _) = engine_with(client, resolver);
    let ctx = ScanContext::new(
        "scan-test",
        &ScanRequest::url("https://scan-target.test/").authorized(true),
        dast_config(false),
        CancellationToken::new(),
    )
    .unwrap();
    let output = analyze(&ctx, &engine).await.unwrap();
    for rule in ["RSS-DAST-003", "RSS-DAST-005", "RSS-DAST-006"] {
        assert!(
            find_rule(&output, rule),
            "missing {rule}: {:?}",
            output.findings
        );
    }
    assert!(
        !find_rule(&output, "RSS-DAST-004"),
        "CSP only applies to HTML responses"
    );
}

#[tokio::test]
async fn cleartext_target_reports_transport() {
    let client = MockHttpClient {
        require_pinned: true,
        ..MockHttpClient::default()
    }
    .with_response(
        "http://scan-target.test/",
        response("http://scan-target.test/", 200, &secure_headers(), &[]),
    );
    let resolver =
        ScriptedResolver::default().with_resolution("scan-target.test", &[ip([93, 184, 216, 34])]);
    let (engine, _) = engine_with(client, resolver);
    let ctx = ScanContext::new(
        "scan-test",
        &ScanRequest::url("http://scan-target.test/").authorized(true),
        dast_config(false),
        CancellationToken::new(),
    )
    .unwrap();
    let output = analyze(&ctx, &engine).await.unwrap();
    assert!(find_rule(&output, "RSS-DAST-001"));
}

#[tokio::test]
async fn redirect_revalidation_blocks_dns_rebinding() {
    let client = MockHttpClient {
        require_pinned: true,
        ..MockHttpClient::default()
    }
    .with_response(
        "https://scan-target.test/",
        response(
            "https://scan-target.test/",
            302,
            &[("Location", "/next")],
            &[],
        ),
    );
    // First resolution is public; by the redirect hop the same hostname
    // re-binds to a private address, which the policy must reject.
    let resolver = ScriptedResolver::default()
        .with_resolution("scan-target.test", &[ip([93, 184, 216, 34])])
        .push("scan-target.test", Ok(vec![ip([10, 0, 0, 1])]));
    let (engine, _) = engine_with(client, resolver);
    let ctx = ScanContext::new(
        "scan-test",
        &ScanRequest::url("https://scan-target.test/").authorized(true),
        dast_config(false),
        CancellationToken::new(),
    )
    .unwrap();
    let error = analyze(&ctx, &engine).await.unwrap_err();
    assert_eq!(error.category(), rss_core::ErrorCategory::Forbidden);
}

#[tokio::test]
async fn redirect_to_disallowed_port_is_blocked_with_diagnostic() {
    let client = MockHttpClient {
        require_pinned: true,
        ..MockHttpClient::default()
    }
    .with_response(
        "https://scan-target.test/",
        response(
            "https://scan-target.test/",
            302,
            &[("Location", "http://scan-target.test:8080/")],
            &[],
        ),
    );
    let resolver =
        ScriptedResolver::default().with_resolution("scan-target.test", &[ip([93, 184, 216, 34])]);
    let (engine, client) = engine_with(client, resolver);
    let ctx = ScanContext::new(
        "scan-test",
        &ScanRequest::url("https://scan-target.test/").authorized(true),
        dast_config(false),
        CancellationToken::new(),
    )
    .unwrap();
    let output = analyze(&ctx, &engine).await.unwrap();
    assert!(output
        .diagnostics
        .iter()
        .any(|d| d.code == "dast.redirect_blocked_by_policy"));
    assert_eq!(client.urls().len(), 1, "blocked hop must not be requested");
}

#[tokio::test]
async fn cross_host_redirect_is_validated_and_followed() {
    let client = MockHttpClient {
        require_pinned: true,
        ..MockHttpClient::default()
    }
    .with_response(
        "https://scan-target.test/",
        response(
            "https://scan-target.test/",
            302,
            &[("Location", "https://other-target.test/landing")],
            &[],
        ),
    )
    .with_response(
        "https://other-target.test/landing",
        response(
            "https://other-target.test/landing",
            200,
            &secure_headers(),
            &[],
        ),
    );
    let resolver = ScriptedResolver::default()
        .with_resolution("scan-target.test", &[ip([93, 184, 216, 34])])
        .with_resolution("other-target.test", &[ip([8, 8, 8, 8])]);
    let (engine, client) = engine_with(client, resolver);
    let ctx = ScanContext::new(
        "scan-test",
        &ScanRequest::url("https://scan-target.test/").authorized(true),
        dast_config(false),
        CancellationToken::new(),
    )
    .unwrap();
    let output = analyze(&ctx, &engine).await.unwrap();
    assert_eq!(
        output.metadata.get("dast.responses_inspected").unwrap(),
        "2"
    );
    assert_eq!(
        client.urls(),
        vec![
            "https://scan-target.test/".to_string(),
            "https://other-target.test/landing".to_string()
        ]
    );
}

#[tokio::test]
async fn redirect_limit_is_reported() {
    let mut client = MockHttpClient {
        require_pinned: true,
        ..MockHttpClient::default()
    };
    for hop in 0..4 {
        client = client.with_response(
            &format!("https://scan-target.test/h{hop}"),
            response(
                &format!("https://scan-target.test/h{hop}"),
                302,
                &[("Location", &format!("/h{}", hop + 1))],
                &[],
            ),
        );
    }
    let resolver = ScriptedResolver::default()
        .with_resolution("scan-target.test", &[ip([93, 184, 216, 34])])
        .with_resolution("scan-target.test", &[ip([93, 184, 216, 34])])
        .with_resolution("scan-target.test", &[ip([93, 184, 216, 34])])
        .with_resolution("scan-target.test", &[ip([93, 184, 216, 34])]);
    let (engine, _) = engine_with(client, resolver);
    let mut config = dast_config(false);
    config.dast.max_redirects = 2;
    let ctx = ScanContext::new(
        "scan-test",
        &ScanRequest::url("https://scan-target.test/h0").authorized(true),
        config,
        CancellationToken::new(),
    )
    .unwrap();
    let output = analyze(&ctx, &engine).await.unwrap();
    assert!(
        output
            .diagnostics
            .iter()
            .any(|d| d.code == "dast.redirect_limit_reached"),
        "diagnostics: {:?}, inspected: {}",
        output.diagnostics,
        output
            .metadata
            .get("dast.responses_inspected")
            .map(String::as_str)
            .unwrap_or("")
    );
    assert_eq!(
        output.metadata.get("dast.responses_inspected").unwrap(),
        "3"
    );
}

#[tokio::test]
async fn first_hop_failure_is_a_diagnostic_not_a_panic() {
    let client = MockHttpClient::default().with_get_error("https://scan-target.test/");
    let resolver =
        ScriptedResolver::default().with_resolution("scan-target.test", &[ip([93, 184, 216, 34])]);
    let (engine, _) = engine_with(client, resolver);
    let ctx = ScanContext::new(
        "scan-test",
        &ScanRequest::url("https://scan-target.test/").authorized(true),
        dast_config(false),
        CancellationToken::new(),
    )
    .unwrap();
    let output = analyze(&ctx, &engine).await.unwrap();
    assert!(output
        .diagnostics
        .iter()
        .any(|d| d.code == "dast.request_failed"));
    assert_eq!(
        output.metadata.get("dast.target_reachable").unwrap(),
        "false"
    );
    assert!(output.findings.is_empty());
}

#[tokio::test]
async fn private_target_without_opt_in_is_forbidden() {
    let client = MockHttpClient {
        require_pinned: true,
        ..MockHttpClient::default()
    };
    let resolver =
        ScriptedResolver::default().with_resolution("scan-target.test", &[ip([10, 0, 0, 5])]);
    let (engine, _) = engine_with(client, resolver);
    let ctx = ScanContext::new(
        "scan-test",
        &ScanRequest::url("https://scan-target.test/").authorized(true),
        dast_config(false),
        CancellationToken::new(),
    )
    .unwrap();
    let error = analyze(&ctx, &engine).await.unwrap_err();
    assert_eq!(error.category(), rss_core::ErrorCategory::Forbidden);
}

#[tokio::test]
async fn metadata_host_target_is_always_forbidden() {
    let client = MockHttpClient {
        require_pinned: true,
        ..MockHttpClient::default()
    };
    let resolver = ScriptedResolver::default();
    let (engine, _) = engine_with(client, resolver);
    for host in [
        "https://metadata.google.internal/",
        "https://metadata.goog/",
    ] {
        // allow_private_targets must not weaken metadata protection.
        let ctx = ScanContext::new(
            "scan-test",
            &ScanRequest::url(host).authorized(true),
            dast_config(true),
            CancellationToken::new(),
        )
        .unwrap();
        let error = analyze(&ctx, &engine).await.unwrap_err();
        assert_eq!(
            error.category(),
            rss_core::ErrorCategory::Forbidden,
            "{host}"
        );
    }
}

#[tokio::test]
async fn loopback_target_works_with_opt_in() {
    let client = MockHttpClient {
        require_pinned: true,
        ..MockHttpClient::default()
    }
    .with_response(
        "http://localhost.test/",
        response("http://localhost.test/", 200, &secure_headers(), &[]),
    );
    let resolver =
        ScriptedResolver::default().with_resolution("localhost.test", &[ip([127, 0, 0, 1])]);
    let (engine, _) = engine_with(client, resolver);
    let ctx = ScanContext::new(
        "scan-test",
        &ScanRequest::url("http://localhost.test/").authorized(true),
        dast_config(true),
        CancellationToken::new(),
    )
    .unwrap();
    let output = analyze(&ctx, &engine).await.unwrap();
    assert_eq!(
        output.metadata.get("dast.target_reachable").unwrap(),
        "true"
    );
}

#[tokio::test]
async fn expired_certificate_is_reported() {
    let client = MockHttpClient::default()
        .with_response(
            "https://scan-target.test/",
            response("https://scan-target.test/", 200, &secure_headers(), &[]),
        )
        .with_tls(
            "scan-target.test",
            TlsInfo {
                negotiated_version: Some("TLSv1_3".into()),
                not_before: Some(0),
                not_after: Some(1_000),
                subject_common_name: None,
            },
        );
    let resolver =
        ScriptedResolver::default().with_resolution("scan-target.test", &[ip([93, 184, 216, 34])]);
    let (engine, _) = engine_with(client, resolver);
    let ctx = ScanContext::new(
        "scan-test",
        &ScanRequest::url("https://scan-target.test/").authorized(true),
        dast_config(false),
        CancellationToken::new(),
    )
    .unwrap();
    let output = analyze(&ctx, &engine).await.unwrap();
    assert!(find_rule(&output, "RSS-DAST-013"));
}

#[tokio::test]
async fn tls_inspection_failure_is_diagnostic() {
    let client = MockHttpClient::default()
        .with_response(
            "https://scan-target.test/",
            response("https://scan-target.test/", 200, &secure_headers(), &[]),
        )
        .with_tls_error("scan-target.test");
    let resolver =
        ScriptedResolver::default().with_resolution("scan-target.test", &[ip([93, 184, 216, 34])]);
    let (engine, _) = engine_with(client, resolver);
    let ctx = ScanContext::new(
        "scan-test",
        &ScanRequest::url("https://scan-target.test/").authorized(true),
        dast_config(false),
        CancellationToken::new(),
    )
    .unwrap();
    let output = analyze(&ctx, &engine).await.unwrap();
    assert!(output
        .diagnostics
        .iter()
        .any(|d| d.code == "dast.tls_inspection_failed"));
    assert!(!find_rule(&output, "RSS-DAST-013"));
}

#[tokio::test]
async fn cancellation_between_hops_stops_the_engine() {
    let token = CancellationToken::new();
    let cancel_during_request = token.clone();
    let client = MockHttpClient {
        require_pinned: true,
        on_request: Mutex::new(Some(Box::new(move || {
            cancel_during_request.cancel();
        }))),
        ..MockHttpClient::default()
    }
    .with_response(
        "https://scan-target.test/",
        response(
            "https://scan-target.test/",
            302,
            &[("Location", "/next")],
            &[],
        ),
    )
    .with_response(
        "https://scan-target.test/next",
        response("https://scan-target.test/next", 200, &secure_headers(), &[]),
    );
    let resolver =
        ScriptedResolver::default().with_resolution("scan-target.test", &[ip([93, 184, 216, 34])]);
    let (engine, _) = engine_with(client, resolver);
    let ctx = ScanContext::new(
        "scan-test",
        &ScanRequest::url("https://scan-target.test/").authorized(true),
        dast_config(false),
        token,
    )
    .unwrap();
    let result = analyze(&ctx, &engine).await;
    assert!(matches!(result, Err(RssError::Cancelled)));
}

#[tokio::test]
async fn truncated_response_is_counted() {
    let mut truncated = response("https://scan-target.test/", 200, &secure_headers(), &[]);
    truncated.body_truncated = true;
    let client = MockHttpClient::default().with_response("https://scan-target.test/", truncated);
    let resolver =
        ScriptedResolver::default().with_resolution("scan-target.test", &[ip([93, 184, 216, 34])]);
    let (engine, _) = engine_with(client, resolver);
    let ctx = ScanContext::new(
        "scan-test",
        &ScanRequest::url("https://scan-target.test/").authorized(true),
        dast_config(false),
        CancellationToken::new(),
    )
    .unwrap();
    let output = analyze(&ctx, &engine).await.unwrap();
    assert_eq!(
        output.metadata.get("dast.truncated_responses").unwrap(),
        "1"
    );
}

#[tokio::test]
async fn engine_reports_rules_and_capabilities() {
    let engine = DastEngine::new();
    assert_eq!(engine.name(), "dast");
    assert!(engine.applies_to(&rss_core::ScanTarget::url("https://x.test/")));
    assert!(!engine.applies_to(&rss_core::ScanTarget::repository("/tmp")));
    let catalog = rss_core::model::RuleCatalog::new(engine.rules());
    catalog.validate().unwrap();
    assert_eq!(catalog.rules.len(), 14);
    assert!(!engine.description().is_empty());
}

#[tokio::test]
async fn cookie_findings_flow_through_engine_output() {
    let client = MockHttpClient::default().with_response(
        "https://scan-target.test/",
        response(
            "https://scan-target.test/",
            200,
            &secure_headers(),
            &["sessionid=SECRETVALUE; Path=/"],
        ),
    );
    let resolver =
        ScriptedResolver::default().with_resolution("scan-target.test", &[ip([93, 184, 216, 34])]);
    let (engine, _) = engine_with(client, resolver);
    let ctx = ScanContext::new(
        "scan-test",
        &ScanRequest::url("https://scan-target.test/").authorized(true),
        dast_config(false),
        CancellationToken::new(),
    )
    .unwrap();
    let output = analyze(&ctx, &engine).await.unwrap();
    assert!(find_rule(&output, "RSS-DAST-007"));
    assert!(find_rule(&output, "RSS-DAST-008"));
    let serialized = serde_json::to_string(&output.findings).unwrap();
    assert!(!serialized.contains("SECRETVALUE"));
    assert!(serialized.contains("sessionid"));
}
