//! GitHub REST API client for issues, comments and commit status checks.

use std::time::Duration;

use reqwest::redirect::Policy;
use rss_core::config::IntegrationsConfig;
use rss_core::error::{Result, RssError};
use rss_core::Redactor;
use serde::Deserialize;
use serde_json::json;

use crate::{
    map_http_error, read_bounded_response, validate_base_url, validate_identifier, validate_marker,
    validate_sha, validate_text, validate_token, CheckState, IssueOutcome,
};

/// Optional token environment variable used by CLI integration commands.
pub const GITHUB_TOKEN_ENV: &str = "GITHUB_TOKEN";

/// Validated `owner/repo` GitHub repository identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitHubRepo {
    owner: String,
    repo: String,
}

impl GitHubRepo {
    /// Parse and validate an `owner/repo` slug.
    pub fn parse(value: &str) -> Result<Self> {
        let trimmed = value.trim();
        let Some((owner, repo)) = trimmed.split_once('/') else {
            return Err(RssError::InvalidInput(
                "GitHub repository must be in owner/repo form".into(),
            ));
        };
        if repo.contains('/') {
            return Err(RssError::InvalidInput(
                "GitHub repository must be in owner/repo form".into(),
            ));
        }
        validate_identifier("GitHub repository owner", owner, false, true)?;
        validate_identifier("GitHub repository name", repo, true, true)?;
        Ok(Self {
            owner: owner.to_string(),
            repo: repo.to_string(),
        })
    }

    /// Repository owner.
    pub fn owner(&self) -> &str {
        &self.owner
    }

    /// Repository name.
    pub fn repo(&self) -> &str {
        &self.repo
    }
}

/// GitHub REST client.
#[derive(Clone)]
pub struct GitHubClient {
    base_url: String,
    token: String,
    http: reqwest::Client,
}

impl std::fmt::Debug for GitHubClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GitHubClient")
            .field("base_url", &self.base_url)
            .field("token", &"<redacted>")
            .finish()
    }
}

#[derive(Deserialize)]
struct IssueResponse {
    number: u64,
    html_url: String,
}

#[derive(Deserialize)]
struct SearchResponse {
    items: Vec<SearchItem>,
}

#[derive(Deserialize)]
struct SearchItem {
    number: u64,
    html_url: String,
}

impl GitHubClient {
    /// Build a client from validated integration settings and a scoped token.
    pub fn new(config: &IntegrationsConfig, token: &str) -> Result<Self> {
        let base_url = validate_base_url(&config.github_base_url)?;
        validate_token(token, "GitHub token")?;
        let http = reqwest::Client::builder()
            .redirect(Policy::none())
            .timeout(Duration::from_secs(config.webhook_timeout_seconds.max(1)))
            .connect_timeout(Duration::from_secs(
                config.webhook_timeout_seconds.clamp(1, 10),
            ))
            .user_agent(concat!("RustSecurityScanner/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|_| RssError::Internal("could not initialize GitHub HTTP client".into()))?;
        Ok(Self {
            base_url,
            token: token.trim().to_string(),
            http,
        })
    }

    /// Create an issue unless an issue with the same dedup marker already exists.
    pub async fn create_issue(
        &self,
        repo: &GitHubRepo,
        title: &str,
        body: &str,
        labels: &[String],
        dedup_marker: &str,
    ) -> Result<IssueOutcome> {
        validate_marker(dedup_marker)?;
        let redactor = Redactor::new();
        let title = redactor.redact_text(title);
        let body = redactor.redact_text(body);
        validate_text("GitHub issue title", &title, 1, 256, false)?;
        validate_text("GitHub issue body", &body, 1, 65_536, true)?;
        if labels.len() > 20 {
            return Err(RssError::InvalidInput(
                "GitHub issue may have at most 20 labels".into(),
            ));
        }
        let mut safe_labels = Vec::new();
        for label in labels {
            let label = redactor.redact_text(label.trim());
            validate_text("GitHub label", &label, 1, 50, false)?;
            safe_labels.push(label);
        }
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        query.append_pair(
            "q",
            &format!(
                "repo:{}/{} is:issue \"{}\"",
                repo.owner, repo.repo, dedup_marker
            ),
        );
        query.append_pair("per_page", "10");
        let url = format!("{}/search/issues?{}", self.base_url, query.finish());
        let response = self.request(reqwest::Method::GET, &url, None).await?;
        let status = response.status().as_u16();
        if !response.status().is_success() {
            return Err(map_http_error(status, "GitHub"));
        }
        let bytes = read_bounded_response(response).await?;
        let search: SearchResponse = serde_json::from_slice(&bytes)
            .map_err(|_| RssError::Serialization("GitHub search response was invalid".into()))?;
        if let Some(existing) = search.items.into_iter().next() {
            return Ok(IssueOutcome::Existing {
                number: existing.number,
                url: existing.html_url,
            });
        }
        let body_with_marker = if body.contains(dedup_marker) {
            body
        } else {
            format!("{body}\n\n<!-- {dedup_marker} -->")
        };
        let payload = json!({
            "title": title,
            "body": body_with_marker,
            "labels": safe_labels,
        });
        let url = format!(
            "{}/repos/{}/{}/issues",
            self.base_url, repo.owner, repo.repo
        );
        let response = self
            .request(reqwest::Method::POST, &url, Some(&payload))
            .await?;
        let status = response.status().as_u16();
        if !response.status().is_success() {
            return Err(map_http_error(status, "GitHub"));
        }
        let bytes = read_bounded_response(response).await?;
        let created: IssueResponse = serde_json::from_slice(&bytes)
            .map_err(|_| RssError::Serialization("GitHub issue response was invalid".into()))?;
        Ok(IssueOutcome::Created {
            number: created.number,
            url: created.html_url,
        })
    }

    /// Add a redacted comment to an existing issue.
    pub async fn comment_issue(
        &self,
        repo: &GitHubRepo,
        issue_number: u64,
        body: &str,
    ) -> Result<()> {
        if issue_number == 0 {
            return Err(RssError::InvalidInput(
                "GitHub issue number must be positive".into(),
            ));
        }
        let body = Redactor::new().redact_text(body);
        validate_text("GitHub comment body", &body, 1, 65_536, true)?;
        let payload = json!({ "body": body });
        let url = format!(
            "{}/repos/{}/{}/issues/{issue_number}/comments",
            self.base_url, repo.owner, repo.repo
        );
        let response = self
            .request(reqwest::Method::POST, &url, Some(&payload))
            .await?;
        let status = response.status().as_u16();
        if !response.status().is_success() {
            return Err(map_http_error(status, "GitHub"));
        }
        let _ = read_bounded_response(response).await?;
        Ok(())
    }

    /// Create a commit status check for a commit (e.g. pull request head).
    pub async fn create_status(
        &self,
        repo: &GitHubRepo,
        sha: &str,
        state: CheckState,
        context: &str,
        description: &str,
        target_url: Option<&str>,
    ) -> Result<()> {
        let sha = validate_sha(sha)?;
        let redactor = Redactor::new();
        let context = redactor.redact_text(context.trim());
        let description = redactor.redact_text(description.trim());
        validate_text("GitHub status context", &context, 1, 100, false)?;
        validate_text("GitHub status description", &description, 1, 140, false)?;
        let mut payload = json!({
            "state": state.github(),
            "context": context,
            "description": description,
        });
        if let Some(target_url) = target_url {
            let parsed = url::Url::parse(target_url.trim())
                .map_err(|_| RssError::InvalidInput("target_url must be a valid URL".into()))?;
            if !matches!(parsed.scheme(), "http" | "https")
                || parsed.host_str().is_none()
                || !parsed.username().is_empty()
                || parsed.password().is_some()
            {
                return Err(RssError::InvalidInput(
                    "target_url must be a safe http/https URL".into(),
                ));
            }
            payload["target_url"] = json!(redactor.redact_url(target_url.trim()));
        }
        let url = format!(
            "{}/repos/{}/{}/statuses/{sha}",
            self.base_url, repo.owner, repo.repo
        );
        let response = self
            .request(reqwest::Method::POST, &url, Some(&payload))
            .await?;
        let status = response.status().as_u16();
        if !response.status().is_success() {
            return Err(map_http_error(status, "GitHub"));
        }
        let _ = read_bounded_response(response).await?;
        Ok(())
    }

    async fn request(
        &self,
        method: reqwest::Method,
        url: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<reqwest::Response> {
        let mut request = self
            .http
            .request(method, url)
            .bearer_auth(&self.token)
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28");
        if let Some(body) = body {
            request = request.json(body);
        }
        request.send().await.map_err(|error| {
            if error.is_timeout() {
                RssError::Timeout("GitHub request timed out".into())
            } else {
                RssError::Network("GitHub request failed".into())
            }
        })
    }
}
