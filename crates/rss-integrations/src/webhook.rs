//! Signed outbound webhook delivery with bounded retries.

use std::time::Duration;

use reqwest::redirect::Policy;
use rss_core::config::IntegrationsConfig;
use rss_core::error::{Result, RssError};
use rss_core::Redactor;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{map_http_error, read_bounded_response};

const MAX_WEBHOOK_PAYLOAD_BYTES: usize = 524_288;

/// Result of a successful webhook delivery.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebhookDelivery {
    pub status: u16,
    pub attempts: u32,
    pub delivery_id: String,
}

/// Signed outbound webhook client.
#[derive(Clone)]
pub struct WebhookClient {
    config: IntegrationsConfig,
    secret: Option<String>,
    http: reqwest::Client,
}

impl std::fmt::Debug for WebhookClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookClient")
            .field("timeout_seconds", &self.config.webhook_timeout_seconds)
            .field("max_retries", &self.config.webhook_max_retries)
            .field("secret", &self.secret.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl WebhookClient {
    /// Build a client. `secret` enables HMAC-SHA256 request signing.
    pub fn new(config: &IntegrationsConfig, secret: Option<&str>) -> Result<Self> {
        if let Some(secret) = secret {
            let secret = secret.trim();
            if secret.is_empty() || secret.len() > 512 || secret.chars().any(char::is_control) {
                return Err(RssError::Config(
                    "webhook signing secret must be 1-512 non-control characters".into(),
                ));
            }
        }
        let http = reqwest::Client::builder()
            .redirect(Policy::none())
            .timeout(Duration::from_secs(config.webhook_timeout_seconds.max(1)))
            .connect_timeout(Duration::from_secs(
                config.webhook_timeout_seconds.clamp(1, 10),
            ))
            .user_agent(concat!("RustSecurityScanner/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|_| RssError::Internal("could not initialize webhook HTTP client".into()))?;
        Ok(Self {
            config: config.clone(),
            secret: secret.map(str::to_string),
            http,
        })
    }

    /// Deliver a redacted payload with bounded retries and optional signature.
    pub async fn deliver(
        &self,
        url: &str,
        event: &str,
        payload: &Value,
    ) -> Result<WebhookDelivery> {
        let url = validate_webhook_url(url, self.config.allow_http_webhooks)?;
        if event.is_empty()
            || event.len() > 64
            || !event
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            return Err(RssError::InvalidInput(
                "webhook event name is invalid".into(),
            ));
        }
        let mut redacted = payload.clone();
        Redactor::new().redact_json(&mut redacted);
        let body = serde_json::to_vec(&redacted)?;
        if body.len() > MAX_WEBHOOK_PAYLOAD_BYTES {
            return Err(RssError::LimitExceeded(
                "webhook payload exceeded the size limit".into(),
            ));
        }
        let delivery_hash = Sha256::digest(&body);
        let event_hash = Sha256::digest(event.as_bytes());
        let mut id_material = Vec::new();
        id_material.extend_from_slice(&event_hash);
        id_material.extend_from_slice(&delivery_hash);
        let delivery_id = hex::encode(&Sha256::digest(&id_material)[..16]);
        let signature = self
            .secret
            .as_deref()
            .map(|secret| format!("sha256={}", hmac_sha256_hex(secret, &body)));
        let attempts = self.config.webhook_max_retries.saturating_add(1).min(6);
        let mut last_status: Option<u16> = None;
        for attempt in 1..=attempts {
            let mut request = self
                .http
                .post(&url)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .header("X-RSS-Event", event)
                .header("X-RSS-Delivery-Id", &delivery_id)
                .body(body.clone());
            if let Some(signature) = &signature {
                request = request.header("X-RSS-Signature", signature);
            }
            match request.send().await {
                Ok(response) => {
                    let status = response.status().as_u16();
                    if response.status().is_success() {
                        // Read a bounded amount of the response body so a slow
                        // receiver cannot stream unbounded data.
                        let _ = read_bounded_response(response).await;
                        return Ok(WebhookDelivery {
                            status,
                            attempts: attempt,
                            delivery_id,
                        });
                    }
                    last_status = Some(status);
                    let retryable = status == 408 || status == 429 || status >= 500;
                    if !retryable || attempt == attempts {
                        break;
                    }
                }
                Err(error) => {
                    let timeout = error.is_timeout();
                    if attempt == attempts {
                        return Err(if timeout {
                            RssError::Timeout("webhook request timed out".into())
                        } else {
                            RssError::Network("webhook request failed".into())
                        });
                    }
                }
            }
            let delay_ms = 50u64.saturating_mul(1u64 << (attempt - 1).min(3));
            tokio::time::sleep(Duration::from_millis(delay_ms.min(500))).await;
        }
        match last_status {
            Some(status) => Err(map_http_error(status, "Webhook")),
            None => Err(RssError::Network("webhook request failed".into())),
        }
    }
}

fn validate_webhook_url(raw: &str, allow_http: bool) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.chars().any(char::is_control) {
        return Err(RssError::InvalidInput(
            "webhook URL must not contain control characters".into(),
        ));
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|_| RssError::InvalidInput("webhook URL is invalid".into()))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| RssError::InvalidInput("webhook URL must include a host".into()))?;
    if !matches!(parsed.scheme(), "https" | "http") {
        return Err(RssError::InvalidInput(
            "webhook URL must use https (or http with explicit opt-in)".into(),
        ));
    }
    if parsed.scheme() == "http" {
        let loopback = matches!(host, "localhost" | "127.0.0.1" | "::1");
        if !allow_http || !loopback {
            return Err(RssError::InvalidInput(
                "plain HTTP webhooks require integrations.allow_http_webhooks = true and a loopback host"
                    .into(),
            ));
        }
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(RssError::InvalidInput(
            "webhook URL must not contain embedded credentials".into(),
        ));
    }
    if parsed.fragment().is_some() {
        return Err(RssError::InvalidInput(
            "webhook URL must not contain a fragment".into(),
        ));
    }
    if host.eq_ignore_ascii_case("metadata.google.internal")
        || host.eq_ignore_ascii_case("metadata.goog")
    {
        return Err(RssError::InvalidInput(
            "webhook URL host is prohibited".into(),
        ));
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        match ip {
            std::net::IpAddr::V4(v4) if v4.octets()[0] == 169 && v4.octets()[1] == 254 => {
                return Err(RssError::InvalidInput(
                    "link-local webhook destinations are prohibited".into(),
                ));
            }
            std::net::IpAddr::V6(v6) if v6.is_unicast_link_local() => {
                return Err(RssError::InvalidInput(
                    "link-local webhook destinations are prohibited".into(),
                ));
            }
            _ => {}
        }
    }
    Ok(trimmed.to_string())
}

/// Compute lowercase hexadecimal HMAC-SHA256.
pub fn hmac_sha256_hex(secret: &str, data: &[u8]) -> String {
    const BLOCK: usize = 64;
    let mut key = [0u8; BLOCK];
    let secret = secret.as_bytes();
    if secret.len() > BLOCK {
        let digest = Sha256::digest(secret);
        key[..32].copy_from_slice(&digest);
    } else {
        key[..secret.len()].copy_from_slice(secret);
    }
    let mut inner = Vec::with_capacity(BLOCK + data.len());
    for byte in &key {
        inner.push(byte ^ 0x36);
    }
    inner.extend_from_slice(data);
    let inner_digest = Sha256::digest(&inner);
    let mut outer = Vec::with_capacity(BLOCK + 32);
    for byte in &key {
        outer.push(byte ^ 0x5c);
    }
    outer.extend_from_slice(&inner_digest);
    hex::encode(Sha256::digest(&outer))
}

/// Verify an `X-RSS-Signature: sha256=<hex>` header in constant time.
pub fn verify_webhook_signature(secret: &str, payload: &[u8], header: &str) -> bool {
    let Some(expected_hex) = header.strip_prefix("sha256=") else {
        return false;
    };
    let expected = hmac_sha256_hex(secret, payload);
    if expected_hex.len() != expected.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in expected.bytes().zip(expected_hex.bytes()) {
        let b = b.to_ascii_lowercase();
        diff |= a ^ b;
    }
    diff == 0
}
