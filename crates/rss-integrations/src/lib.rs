//! GitHub, GitLab and outbound webhook integrations for RSS.
//!
//! All clients use scoped bearer/private tokens provided at runtime (never from
//! configuration files), disable redirects, enforce timeouts and response
//! bounds, and redact report/finding content before transmission. Issue
//! creation includes a deterministic HTML marker and checks for an existing
//! issue with that marker before creating a duplicate.

use serde::{Deserialize, Serialize};

mod github;
mod gitlab;
mod report;
mod webhook;

pub use github::{GitHubClient, GitHubRepo, GITHUB_TOKEN_ENV};
pub use gitlab::{GitLabClient, GITLAB_TOKEN_ENV};
pub use report::{
    render_github_issue_body, render_github_issue_title, render_gitlab_issue_body,
    render_gitlab_issue_title, render_status_description, render_webhook_payload,
};
pub use webhook::{hmac_sha256_hex, verify_webhook_signature, WebhookClient, WebhookDelivery};

/// Maximum accepted response body size for integration HTTP calls.
pub const MAX_RESPONSE_BYTES: usize = 1_048_576;

/// Result of an idempotent issue creation call.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum IssueOutcome {
    Created { number: u64, url: String },
    Existing { number: u64, url: String },
}

impl IssueOutcome {
    /// The issue number/iid.
    pub fn number(&self) -> u64 {
        match self {
            Self::Created { number, .. } | Self::Existing { number, .. } => *number,
        }
    }

    /// The issue web URL.
    pub fn url(&self) -> &str {
        match self {
            Self::Created { url, .. } | Self::Existing { url, .. } => url,
        }
    }

    /// Whether this call created a new issue.
    pub fn created(&self) -> bool {
        matches!(self, Self::Created { .. })
    }
}

/// Validation status for CI checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckState {
    Success,
    Failure,
    Pending,
}

impl CheckState {
    /// Validate from CLI text (`success`, `failure`, `pending`).
    pub fn parse(value: &str) -> rss_core::Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "success" => Ok(Self::Success),
            "failure" | "failed" | "error" => Ok(Self::Failure),
            "pending" => Ok(Self::Pending),
            _ => Err(rss_core::RssError::InvalidInput(
                "state must be success, failure or pending".into(),
            )),
        }
    }

    /// GitHub commit status value.
    pub fn github(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failure => "failure",
            Self::Pending => "pending",
        }
    }

    /// GitLab commit status value.
    pub fn gitlab(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failure => "failed",
            Self::Pending => "pending",
        }
    }
}

pub(crate) fn validate_token(token: &str, name: &str) -> rss_core::Result<()> {
    let trimmed = token.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(rss_core::RssError::Config(format!(
            "{name} must be 1-512 printable non-whitespace characters"
        )));
    }
    Ok(())
}

pub(crate) fn validate_base_url(base_url: &str) -> rss_core::Result<String> {
    let trimmed = base_url.trim().trim_end_matches('/');
    let parsed = url::Url::parse(trimmed)
        .map_err(|_| rss_core::RssError::Config("integration base URL is invalid".into()))?;
    let scheme_ok = parsed.scheme() == "https"
        || (parsed.scheme() == "http"
            && matches!(parsed.host_str(), Some("localhost" | "127.0.0.1" | "::1")));
    if !scheme_ok {
        return Err(rss_core::RssError::Config(
            "integration base URL must use https (http is only allowed for loopback)".into(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(rss_core::RssError::Config(
            "integration base URL must not contain credentials".into(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(rss_core::RssError::Config(
            "integration base URL must not contain query or fragment".into(),
        ));
    }
    Ok(trimmed.to_string())
}

pub(crate) fn validate_marker(marker: &str) -> rss_core::Result<()> {
    if marker.is_empty()
        || marker.len() > 128
        || !marker
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '.' | '_' | '-'))
    {
        return Err(rss_core::RssError::InvalidInput(
            "integration dedup marker is invalid".into(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_text(
    field: &str,
    value: &str,
    min: usize,
    max: usize,
    allow_newlines: bool,
) -> rss_core::Result<()> {
    let chars = value.chars().count();
    if chars < min || chars > max {
        return Err(rss_core::RssError::InvalidInput(format!(
            "{field} must be {min}-{max} characters"
        )));
    }
    let bad = value
        .chars()
        .any(|c| c.is_control() && !(allow_newlines && matches!(c, '\n' | '\t')));
    if bad {
        return Err(rss_core::RssError::InvalidInput(format!(
            "{field} contains invalid control characters"
        )));
    }
    Ok(())
}

pub(crate) fn validate_identifier(
    field: &str,
    value: &str,
    allow_dot: bool,
    allow_dash: bool,
) -> rss_core::Result<()> {
    if value.is_empty()
        || value.len() > 128
        || value.starts_with('.')
        || value.ends_with('.')
        || value.contains("..")
        || !value.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || c == '_'
                || (allow_dot && c == '.')
                || (allow_dash && c == '-')
        })
    {
        return Err(rss_core::RssError::InvalidInput(format!(
            "{field} is invalid"
        )));
    }
    Ok(())
}

pub(crate) fn validate_sha(sha: &str) -> rss_core::Result<String> {
    let trimmed = sha.trim().to_ascii_lowercase();
    if !(7..=64).contains(&trimmed.len()) || !trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(rss_core::RssError::InvalidInput(
            "commit sha must be 7-64 hexadecimal characters".into(),
        ));
    }
    Ok(trimmed)
}

pub(crate) async fn read_bounded_response(
    mut response: reqwest::Response,
) -> rss_core::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| rss_core::RssError::Network("integration response read failed".into()))?
    {
        if bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
            return Err(rss_core::RssError::LimitExceeded(
                "integration response exceeded the size limit".into(),
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

pub(crate) fn map_http_error(status: u16, service: &str) -> rss_core::RssError {
    match status {
        401 => rss_core::RssError::Unauthorized(format!("{service} rejected the token")),
        403 => rss_core::RssError::Forbidden(format!("{service} denied the request")),
        404 => rss_core::RssError::NotFound(format!("{service} resource was not found")),
        409 | 422 => {
            rss_core::RssError::InvalidInput(format!("{service} rejected the request as invalid"))
        }
        429 => rss_core::RssError::LimitExceeded(format!("{service} rate limit exceeded")),
        _ => rss_core::RssError::Network(format!("{service} returned HTTP status {status}")),
    }
}
