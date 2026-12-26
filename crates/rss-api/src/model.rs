//! Versioned API contracts shared by the RSS API server, client, local agent
//! and MCP integration.
//!
//! All endpoints return JSON envelopes with a stable `schema_version`, data,
//! optional pagination metadata, timestamps and server metadata. Errors use a
//! machine-readable [`ApiError`] classification.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use rss_core::context::ScanTarget;
use rss_core::model::{
    Confidence, Evidence, Finding, FindingCategory, FindingStatus, Location, ScanReport,
    ScanStatus, ScanSummary, Severity,
};
use serde::{Deserialize, Serialize};

/// API version advertised in every envelope and `/health` response.
pub const API_VERSION: &str = "1.0.0";
/// Envelope schema version.
pub const API_SCHEMA_VERSION: &str = "1.0.0";
/// Server identifier advertised in envelopes.
pub const API_SERVER_NAME: &str = "rss-api";

/// How a user request was authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthKind {
    /// Organization API bearer token.
    Token,
    /// Interactive browser login session cookie.
    Session,
}

/// Authenticated user context (bearer token or interactive session).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserAuth {
    /// Token id for bearer auth, or session id for interactive sessions.
    pub token_id: String,
    pub org_id: String,
    pub project_id: Option<String>,
    pub role: Role,
    /// Authentication mechanism used for the request.
    pub kind: AuthKind,
    /// User id for interactive sessions (and OIDC-linked users).
    pub user_id: Option<String>,
    /// User email for interactive sessions.
    pub email: Option<String>,
}

/// Authenticated agent context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentAuth {
    pub agent_id: String,
    pub org_id: String,
    pub project_id: String,
}

/// Newly issued token returned once at creation/bootstrap.
#[derive(Clone, PartialEq, Eq)]
pub struct IssuedToken {
    pub token: String,
    pub token_id: String,
    pub org_id: String,
}

impl std::fmt::Debug for IssuedToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedToken")
            .field("token", &"<redacted>")
            .field("token_id", &self.token_id)
            .field("org_id", &self.org_id)
            .finish()
    }
}

/// Stable pagination metadata for list endpoints.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Pagination {
    /// Opaque cursor for the next page, or `None` when there are no more rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    /// True when more rows exist after this page.
    pub has_more: bool,
}

/// A JSON envelope wrapping data with pagination and server metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiEnvelope<T> {
    /// Version of the envelope schema.
    pub schema_version: String,
    /// The payload data.
    pub data: T,
    /// Pagination information for list endpoints.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pagination: Option<Pagination>,
    /// Timestamps in RFC 3339 format.
    pub issued_at: String,
    /// Server-generated metadata.
    pub meta: ApiMeta,
}

/// Server metadata returned with every response.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiMeta {
    /// API version string (e.g. "1.0.0").
    pub api_version: String,
    /// Server identifier.
    pub server: String,
}

/// Auth token carrier used by clients and administrative tooling.
///
/// Token validation happens server-side against SHA-256 hashes stored in the
/// database; raw tokens are never persisted.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiAuthToken {
    /// Opaque bearer token value.
    pub token: String,
    /// Optional project scope. `None` means all projects in the organization.
    pub project_id: Option<String>,
    /// Optional expiration epoch (seconds since Unix epoch).
    pub expires_at: Option<i64>,
}

impl std::fmt::Debug for ApiAuthToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiAuthToken")
            .field("token", &"<redacted>")
            .field("project_id", &self.project_id)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// API error classifications.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "message", rename_all = "snake_case")]
pub enum ApiError {
    /// Authentication required or invalid token.
    Auth,
    /// Request body or path validation failure.
    Validation(String),
    /// Authenticated but not permitted.
    Forbidden(String),
    /// Resource not found.
    NotFound,
    /// Resource state conflict.
    Conflict(String),
    /// Quota, rate, pagination or size limit exceeded.
    LimitExceeded(String),
    /// Internal error (details are not exposed to clients).
    Internal(String),
}

impl ApiError {
    /// HTTP status code corresponding to this error classification.
    pub fn status_code(&self) -> u16 {
        match self {
            Self::Auth => 401,
            Self::Validation(_) => 422,
            Self::Forbidden(_) => 403,
            Self::NotFound => 404,
            Self::Conflict(_) => 409,
            Self::LimitExceeded(_) => 429,
            Self::Internal(_) => 500,
        }
    }
}

/// Error response wrapper used by every failing endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiErrorResponse {
    pub error: ApiError,
}

/// Health response body (not wrapped in an envelope).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthInfo {
    pub status: String,
    pub service: String,
    pub api_version: String,
    pub schema_version: String,
    /// Whether OIDC SSO login is configured on this server.
    #[serde(default)]
    pub oidc_enabled: bool,
}

/// One authorized project.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiProject {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub created_at: String,
}

/// User account metadata returned by user management endpoints.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiUser {
    pub id: String,
    pub email: String,
    pub role: Role,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    pub active: bool,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled_at: Option<String>,
}

/// Create-user request (owners only).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateUserRequest {
    pub email: String,
    pub password: String,
    pub role: Role,
    #[serde(default)]
    pub project_id: Option<String>,
}

/// Interactive login request.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginRequest {
    pub email: String,
    pub password: String,
}

/// Authenticated session/user information for `/v1/auth/me` and login.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthInfo {
    pub auth_kind: AuthKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    pub role: Role,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
}

impl From<&UserAuth> for AuthInfo {
    fn from(auth: &UserAuth) -> Self {
        Self {
            auth_kind: auth.kind,
            user_id: auth.user_id.clone(),
            email: auth.email.clone(),
            role: auth.role,
            project_id: auth.project_id.clone(),
        }
    }
}

/// Create-domain verification request.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateDomainRequest {
    pub domain: String,
}

/// Domain ownership verification challenge state.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiDomain {
    pub domain: String,
    /// DNS TXT record name that must contain `txt_value`.
    pub challenge_name: String,
    /// Exact DNS TXT value proving control of the domain.
    pub txt_value: String,
    pub verified: bool,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_at: Option<String>,
}

/// Stored source snapshot returned only to authorized users.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiSourceSnapshot {
    pub scan_id: String,
    pub files: Vec<ApiSourceFile>,
    pub uploaded_at: String,
}

/// Create-project request body.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateProjectRequest {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
}

/// Role attached to a user API token.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Owner,
    Member,
}

/// Create a scoped user API token (owners only).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateTokenRequest {
    /// Optional project scope. `None` grants organization-wide access.
    #[serde(default)]
    pub project_id: Option<String>,
    /// Role granted to the token (`owner` or `member`).
    pub role: Role,
    /// Optional expiration as Unix epoch seconds.
    #[serde(default)]
    pub expires_at: Option<i64>,
}

/// Response returned once when a user API token is created.
#[derive(Clone, Serialize, Deserialize)]
pub struct IssuedTokenResponse {
    /// Token identifier (safe to display).
    pub token_id: String,
    /// Raw bearer token. Returned exactly once and never stored.
    pub token: String,
    /// Project scope, if any.
    pub project_id: Option<String>,
    /// Role granted to the token.
    pub role: Role,
    /// Optional expiration as Unix epoch seconds.
    pub expires_at: Option<i64>,
}

impl std::fmt::Debug for IssuedTokenResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedTokenResponse")
            .field("token_id", &self.token_id)
            .field("token", &"<redacted>")
            .field("project_id", &self.project_id)
            .field("role", &self.role)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Member => "member",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "owner" => Some(Self::Owner),
            "member" => Some(Self::Member),
            _ => None,
        }
    }
}

/// Scan creation options.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ScanCreateOptions {
    /// Optional metadata tags.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Optional engine allowlist hint (validated against known engine names).
    #[serde(default)]
    pub engines: Vec<String>,
}

/// Create-scan request body.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateScanRequest {
    pub project_id: String,
    pub target_url: String,
    /// Explicit acknowledgement that the caller is authorized to assess the target.
    #[serde(default)]
    pub authorized: bool,
    #[serde(default)]
    pub options: ScanCreateOptions,
}

/// A scan job reported by the API.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiScanJob {
    pub id: String,
    pub project_id: String,
    /// Target kind: `url` (cloud job) or `repository` (agent-imported local scan).
    pub kind: String,
    /// Redacted target display string safe for UI/logs.
    pub target: String,
    pub status: ScanStatus,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub findings_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<ScanSummary>,
    #[serde(default)]
    pub tags: Vec<String>,
}

/// A single finding reported by the API.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiFinding {
    /// Stable finding identifier (prefixed `RSS-`).
    pub id: String,
    pub scan_id: String,
    pub project_id: String,
    /// Rule identifier that produced this finding.
    pub rule_id: String,
    /// Severity of the finding.
    pub severity: Severity,
    /// Confidence in the finding.
    pub confidence: Confidence,
    /// Category of the finding (`secret`, `sast`, `sca`, `dast`).
    pub category: FindingCategory,
    /// Human-readable title.
    pub title: String,
    /// Description.
    pub description: String,
    /// Structured location.
    pub location: Location,
    /// Redacted evidence summary — never raw secret values.
    pub evidence_summary: String,
    /// Redacted evidence attributes.
    #[serde(default)]
    pub attributes: std::collections::BTreeMap<String, String>,
    /// Human-readable remediation guidance.
    pub remediation: String,
    /// Reference URLs or documentation.
    #[serde(default)]
    pub references: Vec<String>,
    /// Finding status in its lifecycle.
    pub status: FindingStatus,
    /// First seen timestamp (RFC 3339).
    pub first_seen: String,
    /// Last seen timestamp (RFC 3339).
    pub last_seen: String,
}

impl ApiFinding {
    /// Convert a normalized finding together with its scan/project context.
    pub fn from_finding(scan_id: &str, project_id: &str, finding: &Finding) -> Self {
        Self {
            id: finding.id.clone(),
            scan_id: scan_id.to_string(),
            project_id: project_id.to_string(),
            rule_id: finding.rule_id.clone(),
            severity: finding.severity,
            confidence: finding.confidence,
            category: finding.category,
            title: finding.title.clone(),
            description: finding.description.clone(),
            location: finding.location.clone(),
            evidence_summary: finding.evidence.summary.clone(),
            attributes: finding.evidence.attributes.clone(),
            remediation: finding.remediation.clone(),
            references: finding.references.clone(),
            status: finding.status,
            first_seen: finding.first_seen.clone(),
            last_seen: finding.last_seen.clone(),
        }
    }
}

/// Agent enrollment request.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentEnrollmentRequest {
    pub project_id: String,
    pub name: String,
}

/// Agent enrollment result. The bearer token is returned exactly once.
#[derive(Clone, Serialize, Deserialize)]
pub struct AgentEnrollment {
    pub agent_id: String,
    pub project_id: String,
    pub token: String,
}

impl std::fmt::Debug for AgentEnrollment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentEnrollment")
            .field("agent_id", &self.agent_id)
            .field("project_id", &self.project_id)
            .field("token", &"<redacted>")
            .finish()
    }
}

/// Agent metadata exposed by list endpoints (never a token).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiAgent {
    pub id: String,
    pub project_id: String,
    pub name: String,
    pub active: bool,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
}

/// Agent heartbeat response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentHeartbeat {
    pub agent_id: String,
    pub project_id: String,
    pub active: bool,
    pub server_time: String,
}

/// One source file uploaded through the separate explicit source opt-in.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ApiSourceFile {
    /// Repository-relative path (no absolute paths or `..` segments).
    pub path: String,
    /// UTF-8 file content.
    pub content: String,
}

/// Explicit source upload request. Source is never uploaded by default and
/// requires `explicit_opt_in = true` plus an agent configured to allow it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentSourceUploadRequest {
    pub explicit_opt_in: bool,
    pub files: Vec<ApiSourceFile>,
}

/// Acknowledgement of a stored explicit source upload.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiSourceUpload {
    pub scan_id: String,
    pub files_count: usize,
    pub total_chars: usize,
    pub uploaded_at: String,
}

/// A claimed agent job. `target_url` is the raw target needed by the agent to
/// perform the authorized passive assessment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentJob {
    pub scan: ApiScanJob,
    pub target_url: String,
}

/// Claim response (`job: None` when the queue is empty).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentJobClaim {
    pub job: Option<AgentJob>,
}

/// Agent failure report body.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentFailRequest {
    pub error: String,
}

/// Update finding status request.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateFindingStatusRequest {
    pub status: FindingStatus,
}

/// Audit event exposed to organization owners.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEvent {
    pub id: i64,
    pub project_id: Option<String>,
    pub actor: String,
    pub action: String,
    pub resource: Option<String>,
    pub outcome: String,
    pub timestamp: String,
}

/// Parsed finding list query filters.
#[derive(Debug, Clone, Default)]
pub struct FindingFilters {
    pub scan_id: Option<String>,
    pub project_id: Option<String>,
    pub severity: Option<Severity>,
    pub category: Option<FindingCategory>,
    pub status: Option<FindingStatus>,
}

/// Encode an offset into an opaque URL-safe base64 cursor.
pub fn encode_cursor(offset: usize) -> String {
    URL_SAFE_NO_PAD.encode(format!("offset:{offset}"))
}

/// Decode and validate an opaque pagination cursor.
pub fn decode_cursor(cursor: &str) -> Result<usize, ApiError> {
    if cursor.is_empty() || cursor.len() > 128 {
        return Err(ApiError::Validation("invalid pagination cursor".into()));
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(cursor)
        .map_err(|_| ApiError::Validation("invalid pagination cursor".into()))?;
    let text = String::from_utf8(decoded)
        .map_err(|_| ApiError::Validation("invalid pagination cursor".into()))?;
    let value = text
        .strip_prefix("offset:")
        .ok_or_else(|| ApiError::Validation("invalid pagination cursor".into()))?;
    let offset = value
        .parse::<usize>()
        .map_err(|_| ApiError::Validation("invalid pagination cursor".into()))?;
    if offset > 10_000_000 {
        return Err(ApiError::Validation("invalid pagination cursor".into()));
    }
    Ok(offset)
}

/// Remove evidence snippets from a report before cloud persistence.
///
/// Cloud submissions contain only redacted findings and metadata by default;
/// raw source excerpts are never uploaded or stored. This helper is applied
/// server-side as defense in depth even if an agent forgot to strip them.
pub fn sanitize_report_for_cloud(report: &mut ScanReport) {
    let redactor = rss_core::Redactor::new();
    report.redact_in_place(&redactor);
    // Repository scans run locally; cloud records keep only the basename of
    // the checkout directory rather than the operator's full filesystem path.
    if let ScanTarget::Repository { path } = &mut report.target {
        let basename = path
            .rsplit(['/', '\\'])
            .next()
            .map(str::trim)
            .filter(|name| !name.is_empty() && *name != "." && *name != "..")
            .unwrap_or("local-repository");
        *path = basename.to_string();
    }
    for finding in &mut report.findings {
        finding.evidence = Evidence {
            summary: finding.evidence.summary.clone(),
            snippets: Vec::new(),
            attributes: finding.evidence.attributes.clone(),
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_roundtrip_and_validation() {
        let cursor = encode_cursor(42);
        assert_eq!(decode_cursor(&cursor).unwrap(), 42);
        assert!(decode_cursor("not-a-cursor").is_err());
        assert!(decode_cursor(&encode_cursor(20_000_000)).is_err());
    }

    #[test]
    fn api_error_serializes_with_stable_type() {
        let error = ApiError::Validation("bad input".into());
        let value = serde_json::to_value(&error).unwrap();
        assert_eq!(value["type"], "validation");
        assert_eq!(value["message"], "bad input");
        let back: ApiError = serde_json::from_value(value).unwrap();
        assert_eq!(back, error);
        assert_eq!(back.status_code(), 422);
    }

    #[test]
    fn auth_token_debug_does_not_expose_token() {
        let token = ApiAuthToken {
            token: "secret-token-value".into(),
            project_id: None,
            expires_at: None,
        };
        let debug = format!("{token:?}");
        assert!(!debug.contains("secret-token-value"));
        assert!(debug.contains("<redacted>"));
    }
}
