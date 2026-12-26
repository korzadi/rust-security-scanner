//! GitLab REST API client for issues, notes and commit status checks.

use std::time::Duration;

use reqwest::redirect::Policy;
use rss_core::config::IntegrationsConfig;
use rss_core::error::{Result, RssError};
use rss_core::Redactor;
use serde::Deserialize;
use serde_json::json;

use crate::{
    map_http_error, read_bounded_response, validate_base_url, validate_marker, validate_sha,
    validate_text, validate_token, CheckState, IssueOutcome,
};

/// Optional token environment variable used by CLI integration commands.
pub const GITLAB_TOKEN_ENV: &str = "GITLAB_TOKEN";

/// GitLab REST client.
#[derive(Clone)]
pub struct GitLabClient {
    base_url: String,
    token: String,
    http: reqwest::Client,
}

impl std::fmt::Debug for GitLabClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GitLabClient")
            .field("base_url", &self.base_url)
            .field("token", &"<redacted>")
            .finish()
    }
}

#[derive(Deserialize)]
struct GitLabIssue {
    iid: u64,
    web_url: String,
}

impl GitLabClient {
    /// Build a client from validated integration settings and a scoped token.
    pub fn new(config: &IntegrationsConfig, token: &str) -> Result<Self> {
        let base_url = validate_base_url(&config.gitlab_base_url)?;
        validate_token(token, "GitLab token")?;
        let http = reqwest::Client::builder()
            .redirect(Policy::none())
            .timeout(Duration::from_secs(config.webhook_timeout_seconds.max(1)))
            .connect_timeout(Duration::from_secs(
                config.webhook_timeout_seconds.clamp(1, 10),
            ))
            .user_agent(concat!("RustSecurityScanner/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|_| RssError::Internal("could not initialize GitLab HTTP client".into()))?;
        Ok(Self {
            base_url,
            token: token.trim().to_string(),
            http,
        })
    }

    /// Create an issue unless an issue with the same dedup marker already exists.
    pub async fn create_issue(
        &self,
        project_id: &str,
        title: &str,
        description: &str,
        labels: &[String],
        dedup_marker: &str,
    ) -> Result<IssueOutcome> {
        validate_project_id(project_id)?;
        validate_marker(dedup_marker)?;
        let redactor = Redactor::new();
        let title = redactor.redact_text(title);
        let description = redactor.redact_text(description);
        validate_text("GitLab issue title", &title, 1, 256, false)?;
        validate_text("GitLab issue description", &description, 1, 65_536, true)?;
        if labels.len() > 20 {
            return Err(RssError::InvalidInput(
                "GitLab issue may have at most 20 labels".into(),
            ));
        }
        let mut safe_labels = Vec::new();
        for label in labels {
            let label = redactor.redact_text(label.trim());
            validate_text("GitLab label", &label, 1, 50, false)?;
            safe_labels.push(label);
        }
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        query.append_pair("state", "all");
        query.append_pair("search", dedup_marker);
        query.append_pair("per_page", "10");
        let url = format!(
            "{}/projects/{project_id}/issues?{}",
            self.base_url,
            query.finish()
        );
        let response = self.request(reqwest::Method::GET, &url, None).await?;
        let status = response.status().as_u16();
        if !response.status().is_success() {
            return Err(map_http_error(status, "GitLab"));
        }
        let bytes = read_bounded_response(response).await?;
        let issues: Vec<GitLabIssue> = serde_json::from_slice(&bytes).map_err(|_| {
            RssError::Serialization("GitLab issue search response was invalid".into())
        })?;
        if let Some(existing) = issues.into_iter().next() {
            return Ok(IssueOutcome::Existing {
                number: existing.iid,
                url: existing.web_url,
            });
        }
        let description = if description.contains(dedup_marker) {
            description
        } else {
            format!("{description}\n\n<!-- {dedup_marker} -->")
        };
        let payload = json!({
            "title": title,
            "description": description,
            "labels": safe_labels.join(","),
        });
        let url = format!("{}/projects/{project_id}/issues", self.base_url);
        let response = self
            .request(reqwest::Method::POST, &url, Some(&payload))
            .await?;
        let status = response.status().as_u16();
        if !response.status().is_success() {
            return Err(map_http_error(status, "GitLab"));
        }
        let bytes = read_bounded_response(response).await?;
        let created: GitLabIssue = serde_json::from_slice(&bytes)
            .map_err(|_| RssError::Serialization("GitLab issue response was invalid".into()))?;
        Ok(IssueOutcome::Created {
            number: created.iid,
            url: created.web_url,
        })
    }

    /// Add a redacted note to an issue.
    pub async fn comment_issue(&self, project_id: &str, issue_iid: u64, body: &str) -> Result<()> {
        validate_project_id(project_id)?;
        if issue_iid == 0 {
            return Err(RssError::InvalidInput(
                "GitLab issue iid must be positive".into(),
            ));
        }
        let body = Redactor::new().redact_text(body);
        validate_text("GitLab note body", &body, 1, 65_536, true)?;
        let payload = json!({ "body": body });
        let url = format!(
            "{}/projects/{project_id}/issues/{issue_iid}/notes",
            self.base_url
        );
        let response = self
            .request(reqwest::Method::POST, &url, Some(&payload))
            .await?;
        let status = response.status().as_u16();
        if !response.status().is_success() {
            return Err(map_http_error(status, "GitLab"));
        }
        let _ = read_bounded_response(response).await?;
        Ok(())
    }

    /// Create a commit status check for a commit.
    pub async fn create_status(
        &self,
        project_id: &str,
        sha: &str,
        state: CheckState,
        name: &str,
        description: &str,
        target_url: Option<&str>,
    ) -> Result<()> {
        validate_project_id(project_id)?;
        let sha = validate_sha(sha)?;
        let redactor = Redactor::new();
        let name = redactor.redact_text(name.trim());
        let description = redactor.redact_text(description.trim());
        validate_text("GitLab status name", &name, 1, 100, false)?;
        validate_text("GitLab status description", &description, 1, 140, false)?;
        let mut payload = json!({
            "state": state.gitlab(),
            "name": name,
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
        let url = format!("{}/projects/{project_id}/statuses/{sha}", self.base_url);
        let response = self
            .request(reqwest::Method::POST, &url, Some(&payload))
            .await?;
        let status = response.status().as_u16();
        if !response.status().is_success() {
            return Err(map_http_error(status, "GitLab"));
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
            .header("PRIVATE-TOKEN", &self.token)
            .header(reqwest::header::ACCEPT, "application/json");
        if let Some(body) = body {
            request = request.json(body);
        }
        request.send().await.map_err(|error| {
            if error.is_timeout() {
                RssError::Timeout("GitLab request timed out".into())
            } else {
                RssError::Network("GitLab request failed".into())
            }
        })
    }
}

fn validate_project_id(project_id: &str) -> Result<()> {
    let trimmed = project_id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 20
        || !trimmed.chars().all(|c| c.is_ascii_digit())
        || trimmed.starts_with('0')
    {
        return Err(RssError::InvalidInput(
            "GitLab project id must be a positive numeric id".into(),
        ));
    }
    Ok(())
}
