//! Async HTTP client for the RSS API, used by the local agent and MCP server.

use std::time::Duration;

use reqwest::redirect::Policy;
use reqwest::Method;
use rss_core::error::{Result, RssError};
use rss_core::model::{FindingStatus, ScanReport};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value;

use crate::model::{
    AgentEnrollment, AgentEnrollmentRequest, AgentFailRequest, AgentHeartbeat, AgentJob,
    AgentSourceUploadRequest, ApiAgent, ApiDomain, ApiEnvelope, ApiError, ApiErrorResponse,
    ApiFinding, ApiProject, ApiScanJob, ApiSourceFile, ApiSourceSnapshot, ApiSourceUpload, ApiUser,
    AuditEvent, CreateDomainRequest, CreateProjectRequest, CreateScanRequest, CreateTokenRequest,
    CreateUserRequest, FindingFilters, HealthInfo, IssuedTokenResponse, Pagination, Role,
    ScanCreateOptions, UpdateFindingStatusRequest,
};
use crate::store::RetentionReport;

/// Maximum accepted response size from the API.
pub const MAX_CLIENT_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// One page of items returned by a list endpoint.
#[derive(Debug, Clone)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub pagination: Option<Pagination>,
}

/// Async client for the RSS HTTP API.
#[derive(Clone)]
pub struct ApiClient {
    base_url: String,
    token: String,
    http: reqwest::Client,
}

impl std::fmt::Debug for ApiClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiClient")
            .field("base_url", &self.base_url)
            .field("token", &"<redacted>")
            .finish()
    }
}

impl ApiClient {
    /// Build a client for `base_url` authenticating with a bearer token.
    ///
    /// HTTPS is required except for loopback HTTP endpoints used in local
    /// deployments and tests. Redirects are never followed.
    pub fn new(base_url: &str, token: impl Into<String>) -> Result<Self> {
        let trimmed = base_url.trim().trim_end_matches('/');
        let parsed = url::Url::parse(trimmed)
            .map_err(|_| RssError::Config("API base URL must be a valid URL".into()))?;
        if !matches!(parsed.scheme(), "https" | "http") {
            return Err(RssError::Config(
                "API base URL must use https (http is only allowed for loopback)".into(),
            ));
        }
        if parsed.scheme() == "http"
            && !matches!(parsed.host_str(), Some("localhost" | "127.0.0.1" | "::1"))
        {
            return Err(RssError::Config(
                "API base URL must use https unless targeting loopback".into(),
            ));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(RssError::Config(
                "API base URL must not contain embedded credentials".into(),
            ));
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(RssError::Config(
                "API base URL must not contain query or fragment components".into(),
            ));
        }
        let token = token.into();
        let token = token.trim().to_string();
        if token.is_empty()
            || token.len() > 512
            || token.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(RssError::Unauthorized("invalid API bearer token".into()));
        }
        let http = reqwest::Client::builder()
            .redirect(Policy::none())
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(10))
            .user_agent(concat!("RustSecurityScanner/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|_| RssError::Internal("could not initialize API HTTP client".into()))?;
        Ok(Self {
            base_url: trimmed.to_string(),
            token,
            http,
        })
    }

    /// Configured API base URL.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    fn url(&self, path: &str) -> String {
        format!("{}/{}", self.base_url, path.trim_start_matches('/'))
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<(reqwest::StatusCode, Vec<u8>)> {
        let mut builder = self
            .http
            .request(method, self.url(path))
            .bearer_auth(&self.token)
            .header("Accept", "application/json");
        if let Some(body) = body {
            builder = builder
                .header("Content-Type", "application/json")
                .body(body);
        }
        let response = builder.send().await.map_err(|error| {
            if error.is_timeout() {
                RssError::Timeout("API request timed out".into())
            } else {
                RssError::Network("API request failed".into())
            }
        })?;
        let status = response.status();
        let mut response = response;
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|error| {
            if error.is_timeout() {
                RssError::Timeout("API response timed out".into())
            } else {
                RssError::Network("API response failed".into())
            }
        })? {
            if bytes.len().saturating_add(chunk.len()) > MAX_CLIENT_RESPONSE_BYTES {
                return Err(RssError::LimitExceeded(
                    "API response exceeded the maximum accepted size".into(),
                ));
            }
            bytes.extend_from_slice(&chunk);
        }
        if !status.is_success() {
            return Err(map_error_response(status.as_u16(), &bytes));
        }
        Ok((status, bytes))
    }

    async fn get_bytes(&self, path: &str) -> Result<Vec<u8>> {
        let (_, bytes) = self.send(Method::GET, path, None).await?;
        Ok(bytes)
    }

    async fn post_bytes(&self, path: &str) -> Result<Vec<u8>> {
        let (_, bytes) = self.send(Method::POST, path, Some(b"{}".to_vec())).await?;
        Ok(bytes)
    }

    async fn post_json<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<ApiEnvelope<T>> {
        let encoded = serde_json::to_vec(body)?;
        let (_, bytes) = self.send(Method::POST, path, Some(encoded)).await?;
        parse_envelope(&bytes)
    }

    async fn get_envelope<T: DeserializeOwned>(&self, path: &str) -> Result<ApiEnvelope<T>> {
        let bytes = self.get_bytes(path).await?;
        parse_envelope(&bytes)
    }

    /// Check API health (authentication still required by our client).
    pub async fn health(&self) -> Result<HealthInfo> {
        let bytes = self.get_bytes("/health").await?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    /// List projects visible to the token.
    pub async fn list_projects(
        &self,
        limit: Option<usize>,
        cursor: Option<&str>,
    ) -> Result<Page<ApiProject>> {
        let path = page_path("/v1/projects", limit, cursor, &[]);
        let envelope = self.get_envelope::<Vec<ApiProject>>(&path).await?;
        Ok(Page {
            items: envelope.data,
            pagination: envelope.pagination,
        })
    }

    /// Create a project.
    pub async fn create_project(
        &self,
        name: &str,
        description: Option<&str>,
    ) -> Result<ApiProject> {
        let body = CreateProjectRequest {
            name: name.to_string(),
            description: description.map(str::to_string),
        };
        let envelope = self
            .post_json::<_, ApiProject>("/v1/projects", &body)
            .await?;
        Ok(envelope.data)
    }

    /// Fetch one project.
    pub async fn get_project(&self, project_id: &str) -> Result<ApiProject> {
        let path = format!("/v1/projects/{}", encode_segment(project_id));
        let envelope = self.get_envelope::<ApiProject>(&path).await?;
        Ok(envelope.data)
    }

    /// Create a scoped user token (owner only).
    pub async fn create_token(&self, request: &CreateTokenRequest) -> Result<IssuedTokenResponse> {
        let envelope = self
            .post_json::<_, IssuedTokenResponse>("/v1/tokens", request)
            .await?;
        Ok(envelope.data)
    }

    /// Revoke a user token by id.
    pub async fn revoke_token(&self, token_id: &str) -> Result<()> {
        let path = format!("/v1/tokens/{}/revoke", encode_segment(token_id));
        let bytes = self.post_bytes(&path).await?;
        let _: ApiEnvelope<Value> = parse_envelope(&bytes)?;
        Ok(())
    }

    /// Create a queued URL scan.
    pub async fn create_scan(
        &self,
        project_id: &str,
        target_url: &str,
        options: ScanCreateOptions,
    ) -> Result<ApiScanJob> {
        let body = CreateScanRequest {
            project_id: project_id.to_string(),
            target_url: target_url.to_string(),
            authorized: true,
            options,
        };
        let envelope = self.post_json::<_, ApiScanJob>("/v1/scans", &body).await?;
        Ok(envelope.data)
    }

    /// List scans with optional project filter.
    pub async fn list_scans(
        &self,
        project_id: Option<&str>,
        limit: Option<usize>,
        cursor: Option<&str>,
    ) -> Result<Page<ApiScanJob>> {
        let mut filters = Vec::new();
        if let Some(project_id) = project_id {
            filters.push(("project_id", project_id));
        }
        let path = page_path("/v1/scans", limit, cursor, &filters);
        let envelope = self.get_envelope::<Vec<ApiScanJob>>(&path).await?;
        Ok(Page {
            items: envelope.data,
            pagination: envelope.pagination,
        })
    }

    /// Fetch one scan.
    pub async fn get_scan(&self, scan_id: &str) -> Result<ApiScanJob> {
        let path = format!("/v1/scans/{}", encode_segment(scan_id));
        let envelope = self.get_envelope::<ApiScanJob>(&path).await?;
        Ok(envelope.data)
    }

    /// Cancel a scan.
    pub async fn cancel_scan(&self, scan_id: &str) -> Result<ApiScanJob> {
        let path = format!("/v1/scans/{}/cancel", encode_segment(scan_id));
        let bytes = self.post_bytes(&path).await?;
        let envelope: ApiEnvelope<ApiScanJob> = parse_envelope(&bytes)?;
        Ok(envelope.data)
    }

    /// List findings for a scan.
    pub async fn list_scan_findings(
        &self,
        scan_id: &str,
        limit: Option<usize>,
        cursor: Option<&str>,
    ) -> Result<Page<ApiFinding>> {
        let path = page_path(
            &format!("/v1/scans/{}/findings", encode_segment(scan_id)),
            limit,
            cursor,
            &[],
        );
        let envelope = self.get_envelope::<Vec<ApiFinding>>(&path).await?;
        Ok(Page {
            items: envelope.data,
            pagination: envelope.pagination,
        })
    }

    /// List findings with optional filters.
    pub async fn list_findings(
        &self,
        filters: &FindingFilters,
        limit: Option<usize>,
        cursor: Option<&str>,
    ) -> Result<Page<ApiFinding>> {
        let mut pairs: Vec<(&str, String)> = Vec::new();
        if let Some(value) = &filters.scan_id {
            pairs.push(("scan_id", value.clone()));
        }
        if let Some(value) = &filters.project_id {
            pairs.push(("project_id", value.clone()));
        }
        if let Some(value) = filters.severity {
            pairs.push(("severity", value.as_str().to_string()));
        }
        if let Some(value) = filters.category {
            pairs.push(("category", value.as_str().to_string()));
        }
        if let Some(value) = filters.status {
            pairs.push(("status", value.as_str().to_string()));
        }
        let path = page_path_owned("/v1/findings", limit, cursor, &pairs);
        let envelope = self.get_envelope::<Vec<ApiFinding>>(&path).await?;
        Ok(Page {
            items: envelope.data,
            pagination: envelope.pagination,
        })
    }

    /// Fetch one finding.
    pub async fn get_finding(&self, finding_id: &str) -> Result<ApiFinding> {
        let path = format!("/v1/findings/{}", encode_segment(finding_id));
        let envelope = self.get_envelope::<ApiFinding>(&path).await?;
        Ok(envelope.data)
    }

    /// Update a finding's workflow status.
    pub async fn update_finding_status(
        &self,
        finding_id: &str,
        status: FindingStatus,
    ) -> Result<ApiFinding> {
        let path = format!("/v1/findings/{}/status", encode_segment(finding_id));
        let body = UpdateFindingStatusRequest { status };
        let envelope = self.post_json::<_, ApiFinding>(&path, &body).await?;
        Ok(envelope.data)
    }

    /// Retrieve a scan report in JSON form.
    pub async fn get_scan_report_json(&self, scan_id: &str) -> Result<ScanReport> {
        let path = format!("/v1/scans/{}/report?format=json", encode_segment(scan_id));
        let envelope = self.get_envelope::<ScanReport>(&path).await?;
        Ok(envelope.data)
    }

    /// Retrieve a scan report rendered as SARIF JSON.
    pub async fn get_scan_report_sarif(&self, scan_id: &str) -> Result<Value> {
        let path = format!("/v1/scans/{}/report?format=sarif", encode_segment(scan_id));
        let envelope = self.get_envelope::<Value>(&path).await?;
        Ok(envelope.data)
    }

    /// Retrieve a scan report rendered as standalone HTML.
    pub async fn get_scan_report_html(&self, scan_id: &str) -> Result<String> {
        let path = format!("/v1/scans/{}/report?format=html", encode_segment(scan_id));
        let bytes = self.get_bytes(&path).await?;
        String::from_utf8(bytes)
            .map_err(|_| RssError::Serialization("API returned non-UTF-8 HTML".into()))
    }

    /// List audit events (owner only).
    pub async fn list_audit(
        &self,
        limit: Option<usize>,
        cursor: Option<&str>,
    ) -> Result<Page<AuditEvent>> {
        let path = page_path("/v1/audit", limit, cursor, &[]);
        let envelope = self.get_envelope::<Vec<AuditEvent>>(&path).await?;
        Ok(Page {
            items: envelope.data,
            pagination: envelope.pagination,
        })
    }

    /// Enroll a local agent for a project (owner only).
    pub async fn enroll_agent(&self, project_id: &str, name: &str) -> Result<AgentEnrollment> {
        let body = AgentEnrollmentRequest {
            project_id: project_id.to_string(),
            name: name.to_string(),
        };
        let envelope = self
            .post_json::<_, AgentEnrollment>("/v1/agents/enroll", &body)
            .await?;
        Ok(envelope.data)
    }

    /// List agents in the token scope.
    pub async fn list_agents(&self, project_id: Option<&str>) -> Result<Vec<ApiAgent>> {
        let mut pairs = Vec::new();
        if let Some(project_id) = project_id {
            pairs.push(("project_id", project_id.to_string()));
        }
        let path = page_path_owned("/v1/agents", Some(200), None, &pairs);
        let envelope = self.get_envelope::<Vec<ApiAgent>>(&path).await?;
        Ok(envelope.data)
    }

    /// Fetch one agent.
    pub async fn get_agent(&self, agent_id: &str) -> Result<ApiAgent> {
        let path = format!("/v1/agents/{}", encode_segment(agent_id));
        let envelope = self.get_envelope::<ApiAgent>(&path).await?;
        Ok(envelope.data)
    }

    /// Revoke an agent (owner only).
    pub async fn revoke_agent(&self, agent_id: &str) -> Result<ApiAgent> {
        let path = format!("/v1/agents/{}/revoke", encode_segment(agent_id));
        let bytes = self.post_bytes(&path).await?;
        let envelope: ApiEnvelope<ApiAgent> = parse_envelope(&bytes)?;
        Ok(envelope.data)
    }

    /// Send an agent heartbeat.
    pub async fn agent_heartbeat(&self) -> Result<AgentHeartbeat> {
        let bytes = self.post_bytes("/v1/agent/heartbeat").await?;
        let envelope: ApiEnvelope<AgentHeartbeat> = parse_envelope(&bytes)?;
        Ok(envelope.data)
    }

    /// Claim a queued scan job, if any.
    pub async fn agent_claim(&self) -> Result<Option<AgentJob>> {
        let bytes = self.post_bytes("/v1/agent/claim").await?;
        let envelope: ApiEnvelope<crate::model::AgentJobClaim> = parse_envelope(&bytes)?;
        Ok(envelope.data.job)
    }

    /// Submit a redacted report for a claimed URL scan.
    pub async fn agent_submit_report(
        &self,
        scan_id: &str,
        report: &ScanReport,
    ) -> Result<ApiScanJob> {
        let path = format!("/v1/agent/scans/{}/report", encode_segment(scan_id));
        let envelope = self.post_json::<_, ApiScanJob>(&path, report).await?;
        Ok(envelope.data)
    }

    /// Mark a claimed scan as failed.
    pub async fn agent_fail_scan(&self, scan_id: &str, error: &str) -> Result<ApiScanJob> {
        let path = format!("/v1/agent/scans/{}/fail", encode_segment(scan_id));
        let body = AgentFailRequest {
            error: error.to_string(),
        };
        let envelope = self.post_json::<_, ApiScanJob>(&path, &body).await?;
        Ok(envelope.data)
    }

    /// Import an agent-run local repository scan report.
    pub async fn agent_import_report(&self, report: &ScanReport) -> Result<ApiScanJob> {
        let envelope = self
            .post_json::<_, ApiScanJob>("/v1/agent/scans/import", report)
            .await?;
        Ok(envelope.data)
    }

    /// Upload source for a previously imported repository scan through the
    /// separate explicit opt-in endpoint.
    pub async fn agent_upload_source(
        &self,
        scan_id: &str,
        files: Vec<ApiSourceFile>,
        explicit_opt_in: bool,
    ) -> Result<ApiSourceUpload> {
        let path = format!("/v1/agent/scans/{}/source", encode_segment(scan_id));
        let body = AgentSourceUploadRequest {
            explicit_opt_in,
            files,
        };
        let envelope = self.post_json::<_, ApiSourceUpload>(&path, &body).await?;
        Ok(envelope.data)
    }

    /// Revoke the agent's own credentials.
    pub async fn agent_revoke_self(&self) -> Result<()> {
        let bytes = self.post_bytes("/v1/agent/revoke").await?;
        let _: ApiEnvelope<Value> = parse_envelope(&bytes)?;
        Ok(())
    }

    /// Create a user account (owners only).
    pub async fn create_user(
        &self,
        email: &str,
        password: &str,
        role: Role,
        project_id: Option<&str>,
    ) -> Result<ApiUser> {
        let body = CreateUserRequest {
            email: email.to_string(),
            password: password.to_string(),
            role,
            project_id: project_id.map(str::to_string),
        };
        let envelope = self.post_json::<_, ApiUser>("/v1/users", &body).await?;
        Ok(envelope.data)
    }

    /// List user accounts (owners only).
    pub async fn list_users(&self) -> Result<Vec<ApiUser>> {
        let envelope = self
            .get_envelope::<Vec<ApiUser>>("/v1/users?limit=200")
            .await?;
        Ok(envelope.data)
    }

    /// Disable a user account and revoke its sessions (owners only).
    pub async fn disable_user(&self, user_id: &str) -> Result<ApiUser> {
        let path = format!("/v1/users/{}/disable", encode_segment(user_id));
        let bytes = self.post_bytes(&path).await?;
        let envelope: ApiEnvelope<ApiUser> = parse_envelope(&bytes)?;
        Ok(envelope.data)
    }

    /// Create or rotate a domain verification challenge (owners only).
    pub async fn create_domain(&self, project_id: &str, domain: &str) -> Result<ApiDomain> {
        let body = CreateDomainRequest {
            domain: domain.to_string(),
        };
        let path = format!("/v1/projects/{}/domains", encode_segment(project_id));
        let envelope = self.post_json::<_, ApiDomain>(&path, &body).await?;
        Ok(envelope.data)
    }

    /// List domain verification challenges.
    pub async fn list_domains(&self, project_id: &str) -> Result<Vec<ApiDomain>> {
        let path = format!("/v1/projects/{}/domains", encode_segment(project_id));
        let envelope = self.get_envelope::<Vec<ApiDomain>>(&path).await?;
        Ok(envelope.data)
    }

    /// Verify a domain challenge using DNS TXT.
    pub async fn verify_domain(&self, project_id: &str, domain: &str) -> Result<ApiDomain> {
        let path = format!(
            "/v1/projects/{}/domains/{}/verify",
            encode_segment(project_id),
            encode_segment(domain)
        );
        let bytes = self.post_bytes(&path).await?;
        let envelope: ApiEnvelope<ApiDomain> = parse_envelope(&bytes)?;
        Ok(envelope.data)
    }

    /// Delete a domain challenge.
    pub async fn delete_domain(&self, project_id: &str, domain: &str) -> Result<()> {
        let path = format!(
            "/v1/projects/{}/domains/{}",
            encode_segment(project_id),
            encode_segment(domain)
        );
        let (_, bytes) = self.send(Method::DELETE, &path, None).await?;
        let _: ApiEnvelope<Value> = parse_envelope(&bytes)?;
        Ok(())
    }

    /// Retrieve the explicit source snapshot for a scan (owners only).
    pub async fn get_scan_source(&self, scan_id: &str) -> Result<ApiSourceSnapshot> {
        let path = format!("/v1/scans/{}/source", encode_segment(scan_id));
        let envelope = self.get_envelope::<ApiSourceSnapshot>(&path).await?;
        Ok(envelope.data)
    }

    /// Run organization retention deletion (organization-scoped owners only).
    pub async fn run_retention(&self, retention_days: Option<u32>) -> Result<RetentionReport> {
        let body = serde_json::json!({
            "retention_days": retention_days
        });
        let envelope = self
            .post_json::<_, RetentionReport>("/v1/admin/retention", &body)
            .await?;
        Ok(envelope.data)
    }
}

fn parse_envelope<T: DeserializeOwned>(bytes: &[u8]) -> Result<ApiEnvelope<T>> {
    serde_json::from_slice(bytes)
        .map_err(|_| RssError::Serialization("API returned an invalid response".into()))
}

fn map_error_response(status: u16, bytes: &[u8]) -> RssError {
    let parsed = serde_json::from_slice::<ApiErrorResponse>(bytes)
        .ok()
        .map(|response| response.error);
    if let Some(error) = parsed {
        return match error {
            ApiError::Auth => RssError::Unauthorized("API authentication failed".into()),
            ApiError::Validation(message) => RssError::InvalidInput(message),
            ApiError::Forbidden(message) => RssError::Forbidden(message),
            ApiError::NotFound => RssError::NotFound("resource not found".into()),
            ApiError::Conflict(message) => RssError::Conflict(message),
            ApiError::LimitExceeded(message) => RssError::LimitExceeded(message),
            ApiError::Internal(_) => RssError::Internal("API internal error".into()),
        };
    }
    match status {
        401 => RssError::Unauthorized("API authentication failed".into()),
        403 => RssError::Forbidden("API request was forbidden".into()),
        404 => RssError::NotFound("resource not found".into()),
        409 => RssError::Conflict("API request conflicted with resource state".into()),
        413 | 429 => RssError::LimitExceeded("API request limit exceeded".into()),
        400 | 422 => RssError::InvalidInput("API request was invalid".into()),
        _ => RssError::Network(format!("API returned HTTP status {status}")),
    }
}

fn encode_segment(value: &str) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.append_pair("v", value);
    let encoded = serializer.finish();
    encoded.strip_prefix("v=").unwrap_or(&encoded).to_string()
}

fn page_path(
    base: &str,
    limit: Option<usize>,
    cursor: Option<&str>,
    filters: &[(&str, &str)],
) -> String {
    let owned: Vec<(&str, String)> = filters
        .iter()
        .map(|(key, value)| (*key, (*value).to_string()))
        .collect();
    page_path_owned(base, limit, cursor, &owned)
}

fn page_path_owned(
    base: &str,
    limit: Option<usize>,
    cursor: Option<&str>,
    filters: &[(&str, String)],
) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (key, value) in filters {
        serializer.append_pair(key, value);
    }
    if let Some(limit) = limit {
        serializer.append_pair("limit", &limit.to_string());
    }
    if let Some(cursor) = cursor {
        serializer.append_pair("cursor", cursor);
    }
    let query = serializer.finish();
    if query.is_empty() {
        base.to_string()
    } else {
        format!("{base}?{query}")
    }
}
