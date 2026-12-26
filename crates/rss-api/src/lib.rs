//! Cloud API, persistence, client and dashboard for Rust Security Scanner (RSS).
//!
//! The API is optional: local CLI scanning works without it. When deployed, it
//! provides versioned, tenant-isolated project, scan, finding, agent and audit
//! management backed by SQLite. Every endpoint except `/health` and the static
//! dashboard requires a bearer token; raw tokens are only ever stored as
//! SHA-256 hashes.
//!
//! ## API versioning
//!
//! Routes live under `/v1/...` and every JSON response uses
//! [`model::ApiEnvelope`] with `schema_version: "1.0.0"`. Errors use
//! [`model::ApiError`] classifications and standard HTTP status codes.
//!
//! ## Tenant isolation
//!
//! User tokens belong to an organization and may be scoped to one project.
//! Agent tokens are scoped to a single project and can only claim, report or
//! import work for that project. Organization and project ownership is
//! enforced in the persistence layer and at every handler boundary.

pub mod auth;
pub mod client;
pub mod dns;
pub mod model;
pub mod oidc;
pub mod server;
pub mod store;
pub mod tls;
pub mod ui;

pub use client::{ApiClient, Page};
pub use model::{
    decode_cursor, encode_cursor, sanitize_report_for_cloud, AgentAuth, AgentEnrollment,
    AgentEnrollmentRequest, AgentFailRequest, AgentHeartbeat, AgentJob, AgentJobClaim,
    AgentSourceUploadRequest, ApiAgent, ApiAuthToken, ApiDomain, ApiEnvelope, ApiError,
    ApiErrorResponse, ApiFinding, ApiMeta, ApiProject, ApiScanJob, ApiSourceFile,
    ApiSourceSnapshot, ApiSourceUpload, ApiUser, AuditEvent, AuthInfo, AuthKind,
    CreateDomainRequest, CreateProjectRequest, CreateScanRequest, CreateTokenRequest,
    CreateUserRequest, FindingFilters, HealthInfo, IssuedTokenResponse, LoginRequest, Pagination,
    Role, ScanCreateOptions, UpdateFindingStatusRequest, UserAuth, API_SCHEMA_VERSION,
    API_SERVER_NAME, API_VERSION,
};
pub use oidc::OidcConfig;
pub use server::{router, run_server, serve, ApiConfig, AppError, AppState};
pub use store::{retention_cutoff_rfc3339, BootstrapInfo, IssuedSession, RetentionReport, Store};
pub use tls::{load_tls_acceptor, serve_router_tls, serve_tls};
