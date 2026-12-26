//! Optional OpenID Connect (SSO) authorization-code flow with PKCE.
//!
//! The server discovers endpoints from `<issuer>/.well-known/openid-configuration`,
//! exchanges the authorization code back-channel with the configured client
//! secret, validates the RS256-signed ID token against the provider JWKS
//! (issuer, audience, expiry, nonce) and requires a verified email claim.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use rss_core::error::{Result, RssError};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::model::Role;

const MAX_OIDC_RESPONSE_BYTES: usize = 524_288;

/// OIDC provider configuration for the API server.
#[derive(Clone)]
pub struct OidcConfig {
    /// Issuer URL (must match the ID token `iss` claim).
    pub issuer: String,
    pub client_id: String,
    /// Client secret; never logged or serialized.
    pub client_secret: String,
    /// Exact callback URL registered with the provider.
    pub redirect_uri: String,
    /// Allow creating a member account on first SSO login.
    pub auto_provision: bool,
    /// Role assigned to auto-provisioned users.
    pub default_role: Role,
    /// Optional allowed email domain list (empty means provider-controlled).
    pub allowed_email_domains: Vec<String>,
}

impl std::fmt::Debug for OidcConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcConfig")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .field("redirect_uri", &self.redirect_uri)
            .field("auto_provision", &self.auto_provision)
            .field("default_role", &self.default_role)
            .field("allowed_email_domains", &self.allowed_email_domains)
            .finish()
    }
}

impl OidcConfig {
    /// Validate configuration before enabling the OIDC routes.
    pub fn validate(&self) -> Result<()> {
        validate_endpoint_url("oidc.issuer", &self.issuer)?;
        if self.client_id.trim().is_empty() || self.client_id.len() > 256 {
            return Err(RssError::Config(
                "oidc.client_id must be a non-empty identifier".into(),
            ));
        }
        if self.client_secret.trim().is_empty() || self.client_secret.len() > 1024 {
            return Err(RssError::Config(
                "oidc.client_secret must be a non-empty secret".into(),
            ));
        }
        validate_endpoint_url("oidc.redirect_uri", &self.redirect_uri)?;
        for domain in &self.allowed_email_domains {
            let domain = domain.trim().trim_start_matches('@').to_ascii_lowercase();
            if domain.is_empty()
                || domain.len() > 253
                || domain.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                return Err(RssError::Config(
                    "oidc.allowed_email_domains contains an invalid domain".into(),
                ));
            }
        }
        Ok(())
    }

    /// Normalized configured issuer without trailing slash.
    pub fn normalized_issuer(&self) -> &str {
        self.issuer.trim().trim_end_matches('/')
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct OidcDiscovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
}

#[derive(Debug, Clone, Deserialize)]
struct JwkSet {
    keys: Vec<Jwk>,
}

#[derive(Debug, Clone, Deserialize)]
struct Jwk {
    #[serde(default)]
    kty: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    alg: Option<String>,
    #[serde(default)]
    n: String,
    #[serde(default)]
    e: String,
}

#[derive(Debug, Clone, Deserialize)]
struct TokenResponse {
    id_token: String,
}

/// Verified identity returned by the OIDC callback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcIdentity {
    pub issuer: String,
    pub subject: String,
    pub email: String,
}

fn validate_endpoint_url(field: &str, value: &str) -> Result<()> {
    let trimmed = value.trim();
    let parsed = url::Url::parse(trimmed)
        .map_err(|_| RssError::Config(format!("{field} must be a valid URL")))?;
    let scheme_ok = parsed.scheme() == "https"
        || (parsed.scheme() == "http"
            && matches!(parsed.host_str(), Some("localhost" | "127.0.0.1" | "::1")));
    if !scheme_ok {
        return Err(RssError::Config(format!(
            "{field} must use https (http is only allowed for loopback)"
        )));
    }
    if parsed.host_str().is_none() {
        return Err(RssError::Config(format!("{field} must include a host")));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(RssError::Config(format!(
            "{field} must not contain embedded credentials"
        )));
    }
    if parsed.fragment().is_some() {
        return Err(RssError::Config(format!(
            "{field} must not contain a fragment"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(RssError::Config(format!(
            "{field} must not contain control characters"
        )));
    }
    Ok(())
}

async fn read_bounded(mut response: reqwest::Response) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| RssError::Network("OIDC provider response failed".into()))?
    {
        if bytes.len().saturating_add(chunk.len()) > MAX_OIDC_RESPONSE_BYTES {
            return Err(RssError::LimitExceeded(
                "OIDC provider response exceeded the size limit".into(),
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

async fn get_json(client: &reqwest::Client, url: &str, field: &str) -> Result<Value> {
    validate_endpoint_url(field, url)?;
    let response = client
        .get(url)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|error| {
            if error.is_timeout() {
                RssError::Timeout(format!("{field} request timed out"))
            } else {
                RssError::Network(format!("{field} request failed"))
            }
        })?;
    if !response.status().is_success() {
        return Err(RssError::Network(format!(
            "{field} returned HTTP status {}",
            response.status().as_u16()
        )));
    }
    let bytes = read_bounded(response).await?;
    serde_json::from_slice(&bytes)
        .map_err(|_| RssError::Serialization(format!("{field} returned invalid JSON")))
}

/// Fetch and validate provider discovery metadata.
pub async fn discover(client: &reqwest::Client, config: &OidcConfig) -> Result<OidcDiscovery> {
    let url = format!(
        "{}/.well-known/openid-configuration",
        config.normalized_issuer()
    );
    let value = get_json(client, &url, "OIDC discovery").await?;
    let discovery: OidcDiscovery = serde_json::from_value(value)
        .map_err(|_| RssError::Serialization("OIDC discovery document is invalid".into()))?;
    if discovery.issuer.trim_end_matches('/') != config.normalized_issuer() {
        return Err(RssError::Network(
            "OIDC discovery issuer did not match configuration".into(),
        ));
    }
    validate_endpoint_url(
        "OIDC authorization_endpoint",
        &discovery.authorization_endpoint,
    )?;
    validate_endpoint_url("OIDC token_endpoint", &discovery.token_endpoint)?;
    validate_endpoint_url("OIDC jwks_uri", &discovery.jwks_uri)?;
    Ok(discovery)
}

/// Generate a PKCE verifier/challenge pair (S256).
pub fn generate_pkce() -> (String, String) {
    let verifier = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

/// Random opaque token for state/nonce/callback session values.
pub fn random_token() -> String {
    format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

/// Build the provider authorization URL.
pub fn authorization_url(
    discovery: &OidcDiscovery,
    config: &OidcConfig,
    state: &str,
    nonce: &str,
    code_challenge: &str,
) -> Result<url::Url> {
    validate_endpoint_url(
        "OIDC authorization_endpoint",
        &discovery.authorization_endpoint,
    )?;
    let mut url = url::Url::parse(&discovery.authorization_endpoint)
        .map_err(|_| RssError::Serialization("OIDC authorization endpoint is invalid".into()))?;
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &config.client_id)
        .append_pair("redirect_uri", &config.redirect_uri)
        .append_pair("scope", "openid email profile")
        .append_pair("state", state)
        .append_pair("nonce", nonce)
        .append_pair("code_challenge", code_challenge)
        .append_pair("code_challenge_method", "S256");
    Ok(url)
}

/// Exchange an authorization code and validate the returned ID token.
pub async fn exchange_code(
    client: &reqwest::Client,
    config: &OidcConfig,
    discovery: &OidcDiscovery,
    code: &str,
    code_verifier: &str,
    expected_nonce: &str,
) -> Result<OidcIdentity> {
    validate_endpoint_url("OIDC token_endpoint", &discovery.token_endpoint)?;
    let response = client
        .post(&discovery.token_endpoint)
        .header(reqwest::header::ACCEPT, "application/json")
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", config.redirect_uri.as_str()),
            ("client_id", config.client_id.as_str()),
            ("client_secret", config.client_secret.as_str()),
            ("code_verifier", code_verifier),
        ])
        .send()
        .await
        .map_err(|error| {
            if error.is_timeout() {
                RssError::Timeout("OIDC token exchange timed out".into())
            } else {
                RssError::Network("OIDC token exchange failed".into())
            }
        })?;
    if !response.status().is_success() {
        return Err(RssError::Unauthorized(format!(
            "OIDC provider rejected the authorization code (HTTP {})",
            response.status().as_u16()
        )));
    }
    let bytes = read_bounded(response).await?;
    let token: TokenResponse = serde_json::from_slice(&bytes)
        .map_err(|_| RssError::Serialization("OIDC token response is invalid".into()))?;
    if token.id_token.trim().is_empty() {
        return Err(RssError::Serialization(
            "OIDC token response omitted id_token".into(),
        ));
    }

    let jwks_value = get_json(client, &discovery.jwks_uri, "OIDC JWKS").await?;
    let jwks: JwkSet = serde_json::from_value(jwks_value)
        .map_err(|_| RssError::Serialization("OIDC JWKS document is invalid".into()))?;
    verify_id_token(&token.id_token, &jwks, config, expected_nonce)
}

fn verify_id_token(
    token: &str,
    jwks: &JwkSet,
    config: &OidcConfig,
    expected_nonce: &str,
) -> Result<OidcIdentity> {
    let header = jsonwebtoken::decode_header(token)
        .map_err(|_| RssError::Serialization("OIDC id_token header is invalid".into()))?;
    if header.alg != Algorithm::RS256 {
        return Err(RssError::Unauthorized(
            "OIDC id_token must use RS256".into(),
        ));
    }
    let jwk = header
        .kid
        .as_deref()
        .and_then(|kid| {
            jwks.keys
                .iter()
                .find(|key| key.kty == "RSA" && key.kid.as_deref() == Some(kid))
        })
        .or_else(|| {
            jwks.keys.iter().find(|key| {
                key.kty == "RSA"
                    && key.alg.as_deref().is_none_or(|alg| alg == "RS256")
                    && !key.n.is_empty()
                    && !key.e.is_empty()
            })
        })
        .ok_or_else(|| {
            RssError::Unauthorized("OIDC provider did not publish a matching RSA key".into())
        })?;
    if jwk.kty != "RSA" || jwk.n.is_empty() || jwk.e.is_empty() {
        return Err(RssError::Unauthorized(
            "OIDC JWK is not a valid RSA signing key".into(),
        ));
    }
    let key = DecodingKey::from_rsa_components(&jwk.n, &jwk.e)
        .map_err(|_| RssError::Unauthorized("OIDC JWK is invalid".into()))?;
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_audience(&[config.client_id.as_str()]);
    validation.set_issuer(&[config.normalized_issuer()]);
    validation.leeway = 60;
    validation.validate_exp = true;
    let decoded = jsonwebtoken::decode::<Value>(token, &key, &validation)
        .map_err(|_| RssError::Unauthorized("OIDC id_token validation failed".into()))?;
    let claims = decoded.claims;
    let nonce = claims
        .get("nonce")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if nonce.is_empty()
        || !crate::auth::constant_time_eq(nonce.as_bytes(), expected_nonce.as_bytes())
    {
        return Err(RssError::Unauthorized(
            "OIDC id_token nonce did not match".into(),
        ));
    }
    if claims.get("email_verified").and_then(Value::as_bool) != Some(true) {
        return Err(RssError::Unauthorized(
            "OIDC provider did not confirm a verified email".into(),
        ));
    }
    let subject = claims
        .get("sub")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty() && value.len() <= 255)
        .ok_or_else(|| RssError::Unauthorized("OIDC id_token has no valid subject".into()))?;
    let email = claims
        .get("email")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty() && value.len() <= 254)
        .ok_or_else(|| RssError::Unauthorized("OIDC id_token has no valid email".into()))?;
    if email.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(RssError::Unauthorized("OIDC email is invalid".into()));
    }
    Ok(OidcIdentity {
        issuer: config.normalized_issuer().to_string(),
        subject: subject.to_string(),
        email: email.to_ascii_lowercase(),
    })
}
