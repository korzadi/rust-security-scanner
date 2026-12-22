//! Local authorized test lab for the passive DAST engine.
//!
//! All tests run against throwaway loopback servers (plain HTTP and rustls
//! TLS with generated self-signed fixtures). No external network access is
//! performed: the engine is given a deterministic loopback resolver.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use rss_core::cancel::CancellationToken;
use rss_core::config::Config;
use rss_core::context::{ScanContext, ScanRequest};
use rss_core::engine::Engine;
use rss_dast::client::{BoundedHttpClient, FetchLimits, HttpClient};
use rss_dast::resolver::MockResolver;
use rss_dast::{DastEngine, NetworkPolicy};

const CERT_VALID: &str = include_str!("fixtures/cert-valid.pem");
const KEY_VALID: &str = include_str!("fixtures/key-valid.pem");
const CERT_SOON: &str = include_str!("fixtures/cert-soon.pem");
const KEY_SOON: &str = include_str!("fixtures/key-soon.pem");

fn loopback_resolver() -> MockResolver {
    MockResolver::new().with_mapping("lab.test", &[IpAddr::from([127, 0, 0, 1])])
}

fn lab_config(port: u16) -> Config {
    let mut config = Config::default();
    config.dast.allow_private_targets = true;
    config.dast.allowed_ports = vec![80, 443, port];
    config
}

fn engine(config: &Config) -> DastEngine {
    DastEngine::with_parts(
        Arc::new(BoundedHttpClient::new(FetchLimits::from_config(
            &config.dast,
        ))),
        Arc::new(loopback_resolver()),
    )
}

/// Serve `routes` (path -> raw HTTP response) on a loopback port.
async fn spawn_http_server(routes: HashMap<String, String>) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let mut buffer = vec![0u8; 8192];
            let read = socket.read(&mut buffer).await.unwrap_or(0);
            let request = String::from_utf8_lossy(&buffer[..read]);
            let path = request.split_whitespace().nth(1).unwrap_or("/").to_string();
            if let Some(response) = routes.get(&path) {
                use tokio::io::AsyncWriteExt;
                let _ = socket.write_all(response.as_bytes()).await;
            }
            let _ = socket.shutdown().await;
        }
    });
    port
}

fn http_response(status_line: &str, headers: &[(&str, &str)], body: &[u8]) -> String {
    let mut response = format!("{status_line}\r\nConnection: close\r\n");
    for (name, value) in headers {
        response.push_str(&format!("{name}: {value}\r\n"));
    }
    response.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    let mut bytes = response.into_bytes();
    bytes.extend_from_slice(body);
    String::from_utf8_lossy(&bytes).to_string()
}

async fn scan_url(url: String, config: Config) -> rss_core::engine::EngineOutput {
    let engine = engine(&config);
    let ctx = ScanContext::new(
        "lab-scan",
        &ScanRequest::url(url).authorized(true),
        config,
        CancellationToken::new(),
    )
    .unwrap();
    engine
        .analyze(&ctx, &rss_core::engine::ScanInput::empty())
        .await
        .unwrap()
}

#[tokio::test]
async fn real_http_server_headers_produce_findings() {
    let mut routes = HashMap::new();
    routes.insert(
        "/".to_string(),
        http_response(
            "HTTP/1.1 200 OK",
            &[("Server", "labserver/1.0"), ("X-Powered-By", "lab")],
            b"hello lab",
        ),
    );
    let port = spawn_http_server(routes).await;
    let output = scan_url(format!("http://lab.test:{port}/"), lab_config(port)).await;

    assert_eq!(
        output.metadata.get("dast.target_reachable").unwrap(),
        "true"
    );
    let rules: Vec<&str> = output.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(
        rules.contains(&"RSS-DAST-001"),
        "rules: {rules:?}, diagnostics: {:?}, meta: {:?}",
        output.diagnostics,
        output.metadata
    ); // cleartext
    assert!(
        !rules.contains(&"RSS-DAST-003"),
        "HSTS applies to HTTPS only"
    );
    assert!(rules.contains(&"RSS-DAST-005")); // no X-Content-Type-Options
    assert!(rules.contains(&"RSS-DAST-011")); // server version
    assert!(rules.contains(&"RSS-DAST-012")); // x-powered-by
    assert_eq!(
        output.metadata.get("dast.responses_inspected").unwrap(),
        "1"
    );
}

#[tokio::test]
async fn real_redirect_chain_is_followed_and_analyzed() {
    let mut routes = HashMap::new();
    routes.insert(
        "/start".to_string(),
        http_response("HTTP/1.1 302 Found", &[("Location", "/landing")], b""),
    );
    routes.insert(
        "/landing".to_string(),
        http_response(
            "HTTP/1.1 200 OK",
            &[("X-Content-Type-Options", "nosniff")],
            b"ok",
        ),
    );
    let port = spawn_http_server(routes).await;
    let output = scan_url(format!("http://lab.test:{port}/start"), lab_config(port)).await;
    assert_eq!(
        output.metadata.get("dast.responses_inspected").unwrap(),
        "2"
    );
    // A cleartext redirect between HTTP hops must not report a downgrade.
    assert!(!output.findings.iter().any(|f| f.rule_id == "RSS-DAST-002"));
}

#[tokio::test]
async fn oversized_response_is_truncated_not_stored() {
    let body = vec![b'x'; 200_000];
    let mut routes = HashMap::new();
    routes.insert(
        "/".to_string(),
        http_response("HTTP/1.1 200 OK", &[], &body),
    );
    let port = spawn_http_server(routes).await;
    let output = scan_url(format!("http://lab.test:{port}/"), lab_config(port)).await;
    assert_eq!(
        output.metadata.get("dast.truncated_responses").unwrap(),
        "1",
        "response exceeding the configured cap must be truncated"
    );
    let serialized = serde_json::to_string(&output.findings).unwrap();
    assert!(!serialized.contains("xxxxxxxx"));
}

#[tokio::test]
async fn closed_port_yields_request_failed_diagnostic() {
    // Bind and immediately drop a listener to obtain a deterministically
    // closed loopback port.
    let port = {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap().port()
    };
    let output = scan_url(format!("http://lab.test:{port}/"), lab_config(port)).await;
    assert!(
        output
            .diagnostics
            .iter()
            .any(|d| d.code == "dast.request_failed"),
        "output: {}",
        serde_json::to_string(&output).unwrap()
    );
    assert_eq!(
        output.metadata.get("dast.target_reachable").unwrap(),
        "false"
    );
    assert!(output.findings.is_empty());
}

/// Run a rustls TLS server with the given fixture certificate on loopback.
async fn spawn_tls_server(cert_pem: &'static str, key_pem: &'static str) -> u16 {
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::TlsAcceptor;

    let certificates = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
    #[allow(deprecated)] // lab TLS server: post-quantum KEM support is not needed
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certificates, key)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            let Ok(mut tls) = acceptor.accept(socket).await else {
                continue;
            };
            let mut buffer = vec![0u8; 8192];
            let _ = tls.read(&mut buffer).await;
            let body = b"secure lab";
            let response = format!(
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            let _ = tls.write_all(response.as_bytes()).await;
            let _ = tls.write_all(body).await;
            let _ = tls.shutdown().await;
        }
    });
    port
}

#[tokio::test]
async fn tls_inspection_reads_certificate_validity() {
    let port = spawn_tls_server(CERT_VALID, KEY_VALID).await;
    let client = BoundedHttpClient::new(FetchLimits {
        connect_timeout: std::time::Duration::from_secs(5),
        total_timeout: std::time::Duration::from_secs(10),
        max_response_bytes: 65_536,
        user_agent: "RustSecurityScanner/test".into(),
    });
    let url = url::Url::parse(&format!("https://lab.test:{port}/")).unwrap();
    let info = client
        .tls_info(&url, Some(IpAddr::from([127, 0, 0, 1])))
        .await
        .expect("inspection handshake must succeed");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let not_after = info.not_after.expect("validity window must be parsed");
    assert!(
        not_after > now + 300 * 24 * 3600,
        "fixture is valid for years"
    );
    assert!(info.negotiated_version.is_some());
}

#[tokio::test]
async fn tls_inspection_detects_expiring_certificate() {
    let port = spawn_tls_server(CERT_SOON, KEY_SOON).await;
    let config = lab_config(port);
    let engine = engine(&config);
    let ctx = ScanContext::new(
        "lab-scan",
        &ScanRequest::url(format!("https://lab.test:{port}/")).authorized(true),
        config,
        CancellationToken::new(),
    )
    .unwrap();
    let output = engine
        .analyze(&ctx, &rss_core::engine::ScanInput::empty())
        .await
        .unwrap();
    // The self-signed certificate is not trusted by the verifying HTTP
    // client, so the request itself fails — but TLS observation is
    // independent and still reports the expiring certificate.
    assert!(output.findings.iter().any(|f| f.rule_id == "RSS-DAST-014"));
    assert!(output
        .diagnostics
        .iter()
        .any(|d| d.code == "dast.request_failed"));
}

#[tokio::test]
async fn policy_rejects_metadata_targets_before_any_io() {
    let policy = NetworkPolicy::new(true, &[80, 443]);
    let url = url::Url::parse("https://metadata.google.internal/").unwrap();
    assert!(policy.validate_url(&url).is_err());
    let url = url::Url::parse("https://metadata.goog./").unwrap();
    assert!(policy.validate_url(&url).is_err());
}
