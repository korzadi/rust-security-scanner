//! Bounded HTTP fetch and TLS inspection for passive checks.
//!
//! The HTTP client never follows redirects automatically (the engine
//! re-validates every hop), enforces connect/total timeouts and a hard
//! response-size cap, and never retains response bodies. The TLS inspector
//! performs a separate handshake with certificate verification deliberately
//! disabled: it exists only to observe certificate validity dates and the
//! negotiated protocol version. It must never be used to make trust
//! decisions — all actual HTTP requests use reqwest with full verification.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rss_core::error::{Result, RssError};

use crate::policy::effective_port;
use crate::resolver::TargetResolver;

/// Maximum response headers retained for analysis.
pub const MAX_RESPONSE_HEADERS: usize = 100;
/// Maximum characters retained per header value.
pub const MAX_HEADER_VALUE_CHARS: usize = 1024;
/// Maximum Set-Cookie headers analyzed per response.
pub const MAX_COOKIE_HEADERS: usize = 20;

/// One observed HTTP response. The body is never stored; only its size and
/// truncation state are recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedResponse {
    /// URL this single request was made against (no fragment).
    pub url: String,
    pub status: u16,
    /// Response headers in wire order (capped, values truncated).
    pub headers: Vec<(String, String)>,
    /// All Set-Cookie header values (capped count and length).
    pub set_cookie: Vec<String>,
    pub content_type: Option<String>,
    pub body_bytes_read: u64,
    pub body_truncated: bool,
}

impl FetchedResponse {
    /// Case-insensitive first header lookup.
    pub fn header(&self, name: &str) -> Option<&str> {
        let name = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(key, _)| key.to_ascii_lowercase() == name)
            .map(|(_, value)| value.as_str())
    }

    /// All values of a repeated header, in wire order.
    pub fn header_all(&self, name: &str) -> Vec<&str> {
        let name = name.to_ascii_lowercase();
        self.headers
            .iter()
            .filter(|(key, _)| key.to_ascii_lowercase() == name)
            .map(|(_, value)| value.as_str())
            .collect()
    }

    pub fn is_redirect(&self) -> bool {
        (300..400).contains(&self.status)
    }
}

/// Observed TLS properties of one handshake.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TlsInfo {
    pub negotiated_version: Option<String>,
    /// Unix timestamps of the leaf certificate validity window.
    pub not_before: Option<i64>,
    pub not_after: Option<i64>,
    pub subject_common_name: Option<String>,
}

/// Limits applied by a fetching client, derived from the DAST configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchLimits {
    pub connect_timeout: Duration,
    pub total_timeout: Duration,
    pub max_response_bytes: u64,
    pub user_agent: String,
}

impl FetchLimits {
    pub fn from_config(config: &rss_core::config::DastConfig) -> Self {
        Self {
            connect_timeout: Duration::from_secs(config.connect_timeout_seconds),
            total_timeout: Duration::from_secs(config.timeout_seconds),
            max_response_bytes: config.max_response_bytes,
            user_agent: config.user_agent.clone(),
        }
    }
}

/// Issues single bounded GET requests against validated targets.
#[async_trait]
pub trait HttpClient: Send + Sync {
    /// Fetch one URL, optionally pinned to a policy-approved address. The
    /// client must never follow redirects; 3xx responses are returned as-is.
    async fn get(&self, url: &url::Url, pinned: Option<IpAddr>) -> Result<FetchedResponse>;

    /// Observe TLS properties of an HTTPS endpoint (port comes from the
    /// URL), optionally pinned to a policy-approved address. Verification is
    /// disabled by design; see the module documentation.
    async fn tls_info(&self, url: &url::Url, pinned: Option<IpAddr>) -> Result<TlsInfo>;
}

/// Production client: reqwest for HTTP, rustls for TLS observation.
#[derive(Debug)]
pub struct BoundedHttpClient {
    limits: FetchLimits,
}

impl BoundedHttpClient {
    pub fn new(limits: FetchLimits) -> Self {
        Self { limits }
    }
}

#[async_trait]
impl HttpClient for BoundedHttpClient {
    async fn get(&self, url: &url::Url, pinned: Option<IpAddr>) -> Result<FetchedResponse> {
        let Some(host) = url.host_str().map(str::to_string) else {
            return Err(RssError::InvalidInput("URL has no host".into()));
        };
        let port = effective_port(url);
        let client = {
            let mut builder = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                // A scanner must contact the policy-validated address
                // directly: ambient proxy environment variables would bypass
                // IP pinning and leak target metadata to an unrelated proxy.
                .no_proxy()
                .connect_timeout(self.limits.connect_timeout)
                .timeout(self.limits.total_timeout)
                .user_agent(&self.limits.user_agent);
            if let Some(ip) = pinned {
                builder = builder.resolve(&host, SocketAddr::new(ip, port));
            }
            builder.build().map_err(|err| {
                RssError::Network(format!("HTTP client initialization failed: {err}"))
            })?
        };
        let response = client
            .get(url.clone())
            .send()
            .await
            .map_err(|err| RssError::Network(format!("request failed: {err}")))?;
        let status = response.status().as_u16();

        let mut headers = Vec::new();
        for (name, value) in response.headers().iter() {
            if headers.len() >= MAX_RESPONSE_HEADERS {
                break;
            }
            let value = String::from_utf8_lossy(value.as_bytes());
            let value = truncate_chars(&value, MAX_HEADER_VALUE_CHARS).to_string();
            headers.push((name.as_str().to_string(), value));
        }
        let set_cookie = response
            .headers()
            .get_all(reqwest::header::SET_COOKIE)
            .iter()
            .take(MAX_COOKIE_HEADERS)
            .map(|value| {
                truncate_chars(
                    &String::from_utf8_lossy(value.as_bytes()),
                    MAX_HEADER_VALUE_CHARS,
                )
                .to_string()
            })
            .collect();
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(|value| truncate_chars(value, 256).to_string());

        let mut body_bytes_read: u64 = 0;
        let mut body_truncated = false;
        let mut body = response;
        while let Some(chunk) = body
            .chunk()
            .await
            .map_err(|err| RssError::Network(format!("response body read failed: {err}")))?
        {
            let chunk_len = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
            if body_bytes_read + chunk_len > self.limits.max_response_bytes {
                body_truncated = true;
                break;
            }
            body_bytes_read += chunk_len;
        }

        Ok(FetchedResponse {
            url: url.as_str().to_string(),
            status,
            headers,
            set_cookie,
            content_type,
            body_bytes_read,
            body_truncated,
        })
    }

    async fn tls_info(&self, url: &url::Url, pinned: Option<IpAddr>) -> Result<TlsInfo> {
        let Some(host) = url.host_str().map(str::to_string) else {
            return Err(RssError::InvalidInput("URL has no host".into()));
        };
        let port = effective_port(url);
        if port == 0 {
            return Err(RssError::InvalidInput("URL has no port".into()));
        }
        let address = match pinned {
            Some(ip) => SocketAddr::new(ip, port),
            None => {
                let mut resolved = crate::resolver::SystemResolver
                    .resolve(&host)
                    .await?
                    .into_iter();
                resolved
                    .next()
                    .map(|ip| SocketAddr::new(ip, port))
                    .ok_or_else(|| RssError::Network("host resolved to no addresses".into()))?
            }
        };
        let connect = tokio::time::timeout(
            self.limits.connect_timeout,
            tokio::net::TcpStream::connect(address),
        )
        .await
        .map_err(|_| RssError::Timeout("TLS connect timed out".into()))?
        .map_err(|err| RssError::Network(format!("TLS connect failed: {err}")))?;

        #[allow(deprecated)] // inspect-only handshake: post-quantum KEM support is not needed
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|err| RssError::Network(format!("TLS configuration failed: {err}")))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InspectOnlyVerifier::new()))
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let server_name = rustls_pki_types::ServerName::try_from(host.to_string())
            .map_err(|_| RssError::InvalidInput("invalid TLS server name".into()))?;
        let handshake = tokio::time::timeout(
            self.limits.total_timeout,
            connector.connect(server_name, connect),
        )
        .await
        .map_err(|_| RssError::Timeout("TLS handshake timed out".into()))?
        .map_err(|err| RssError::Network(format!("TLS handshake failed: {err}")))?;

        let (_, connection) = handshake.get_ref();
        let negotiated_version = connection
            .protocol_version()
            .map(|version| format!("{version:?}"));
        let Some(certificates) = connection.peer_certificates() else {
            return Ok(TlsInfo {
                negotiated_version,
                ..TlsInfo::default()
            });
        };
        let Some(leaf) = certificates.first() else {
            return Ok(TlsInfo {
                negotiated_version,
                ..TlsInfo::default()
            });
        };
        let Ok((_remainder, certificate)) = x509_parser::parse_x509_certificate(leaf.as_ref())
        else {
            return Ok(TlsInfo {
                negotiated_version,
                ..TlsInfo::default()
            });
        };
        let validity = certificate.validity();
        let subject_common_name = certificate
            .subject()
            .iter_common_name()
            .next()
            .and_then(|attr| attr.as_str().ok())
            .map(|name| truncate_chars(name, 256).to_string());
        Ok(TlsInfo {
            negotiated_version,
            not_before: Some(validity.not_before.timestamp()),
            not_after: Some(validity.not_after.timestamp()),
            subject_common_name,
        })
    }
}

fn truncate_chars(value: &str, max_chars: usize) -> &str {
    match value.char_indices().nth(max_chars) {
        Some((index, _)) => &value[..index],
        None => value,
    }
}

/// Truncate free-form text retained in evidence to a maximum character count.
pub fn truncate_public(value: &str, max_chars: usize) -> String {
    truncate_chars(value, max_chars).to_string()
}

/// Certificate verifier that accepts everything. Used exclusively by the TLS
/// inspector to observe certificate contents; never for trust decisions.
#[derive(Debug)]
struct InspectOnlyVerifier {
    supported_schemes: Vec<rustls::SignatureScheme>,
}

impl InspectOnlyVerifier {
    fn new() -> Self {
        #[allow(deprecated)] // inspect-only verifier: no trust decisions are made here
        let supported_schemes = rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes();
        Self { supported_schemes }
    }
}

impl rustls::client::danger::ServerCertVerifier for InspectOnlyVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls_pki_types::CertificateDer<'_>,
        _intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _server_name: &rustls_pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.supported_schemes.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_chars_respects_char_boundaries() {
        assert_eq!(truncate_chars("hello", 10), "hello");
        assert_eq!(truncate_chars("hello", 3), "hel");
        assert_eq!(truncate_chars("héllo", 2), "hé");
    }

    #[test]
    fn fetched_response_header_lookup_is_case_insensitive() {
        let response = FetchedResponse {
            url: "https://example.test/".into(),
            status: 200,
            headers: vec![("Content-Type".into(), "text/html".into())],
            set_cookie: Vec::new(),
            content_type: Some("text/html".into()),
            body_bytes_read: 0,
            body_truncated: false,
        };
        assert_eq!(response.header("content-type"), Some("text/html"));
        assert_eq!(response.header_all("CONTENT-TYPE"), vec!["text/html"]);
        assert!(response.header("Strict-Transport-Security").is_none());
        assert!(!response.is_redirect());
    }
}
