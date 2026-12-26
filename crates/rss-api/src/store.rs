//! SQLite persistence for the RSS cloud API.
//!
//! Every query is scoped by organization and (where applicable) project so
//! cross-tenant access is impossible at the data-access layer. Raw bearer
//! tokens are never stored; only SHA-256 hashes are persisted.

use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rss_core::clock::now_rfc3339;
use rss_core::context::ScanTarget;
use rss_core::error::{Result, RssError};
use rss_core::model::{
    Finding, FindingCategory, FindingStatus, ScanReport, ScanStatus, ScanSummary, Severity,
};
use rss_core::Redactor;
use rusqlite::backup::Backup;
use rusqlite::{params, params_from_iter, types::Value as SqlValue, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::auth::{hash_password, verify_password};
use crate::model::{
    sanitize_report_for_cloud, AgentAuth, ApiAgent, ApiDomain, ApiFinding, ApiProject, ApiScanJob,
    ApiSourceFile, ApiSourceSnapshot, ApiSourceUpload, ApiUser, AuditEvent, AuthKind,
    FindingFilters, IssuedToken, Role, ScanCreateOptions, UserAuth,
};

const SCHEMA: &str = r#"
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS organizations (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations(id),
    name TEXT NOT NULL,
    description TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS api_tokens (
    id TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    org_id TEXT NOT NULL REFERENCES organizations(id),
    project_id TEXT REFERENCES projects(id),
    role TEXT NOT NULL,
    expires_at INTEGER,
    revoked_at TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS agents (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations(id),
    project_id TEXT NOT NULL REFERENCES projects(id),
    name TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    last_seen_at TEXT,
    revoked_at TEXT
);
CREATE TABLE IF NOT EXISTS scan_jobs (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations(id),
    project_id TEXT NOT NULL REFERENCES projects(id),
    kind TEXT NOT NULL,
    target_display TEXT NOT NULL,
    target_url TEXT,
    status TEXT NOT NULL,
    options_json TEXT NOT NULL,
    created_by TEXT NOT NULL,
    claimed_by TEXT,
    created_at TEXT NOT NULL,
    started_at TEXT,
    completed_at TEXT,
    findings_count INTEGER,
    error TEXT,
    summary_json TEXT,
    report_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_scan_jobs_org_project ON scan_jobs(org_id, project_id);
CREATE INDEX IF NOT EXISTS idx_scan_jobs_status ON scan_jobs(org_id, project_id, status);
CREATE TABLE IF NOT EXISTS findings (
    rowid INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL,
    org_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    scan_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    status TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    evidence_summary TEXT NOT NULL,
    remediation TEXT NOT NULL,
    references_json TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    finding_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(org_id, scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_id ON findings(org_id, id);
CREATE TABLE IF NOT EXISTS agent_sources (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    scan_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    files_json TEXT NOT NULL,
    uploaded_at TEXT NOT NULL,
    UNIQUE(org_id, scan_id)
);
CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id TEXT NOT NULL,
    project_id TEXT,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    resource TEXT,
    outcome TEXT NOT NULL,
    timestamp TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations(id),
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT,
    role TEXT NOT NULL,
    project_id TEXT REFERENCES projects(id),
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    disabled_at TEXT
);
CREATE TABLE IF NOT EXISTS user_sessions (
    id TEXT PRIMARY KEY,
    session_hash TEXT NOT NULL UNIQUE,
    user_id TEXT NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS oidc_identities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    user_id TEXT NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL,
    UNIQUE(issuer, subject)
);
CREATE TABLE IF NOT EXISTS project_domains (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    domain TEXT NOT NULL,
    token TEXT NOT NULL,
    created_at TEXT NOT NULL,
    verified_at TEXT,
    UNIQUE(org_id, project_id, domain)
);
"#;

/// SQLite-backed store.
pub struct Store {
    conn: Mutex<Connection>,
    key: Option<String>,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store")
            .field("database", &"sqlite")
            .field("encrypted", &self.key.is_some())
            .finish()
    }
}

struct AuthRow {
    token_id: String,
    org_id: String,
    project_id: Option<String>,
    role: String,
    expires_at: Option<i64>,
}

/// Bootstrap result for the initial organization owner token.
#[derive(Debug, Clone)]
pub struct BootstrapInfo {
    pub org_id: String,
    pub token_id: String,
}

/// Newly issued interactive session (returned once for cookie creation).
#[derive(Clone)]
pub struct IssuedSession {
    pub token: String,
    pub auth: UserAuth,
    pub user: ApiUser,
    pub expires_at: i64,
}

impl std::fmt::Debug for IssuedSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedSession")
            .field("token", &"<redacted>")
            .field("auth", &self.auth)
            .field("user", &self.user)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Result of a retention purge.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RetentionReport {
    pub cutoff: String,
    pub scans_deleted: usize,
    pub findings_deleted: usize,
    pub source_uploads_deleted: usize,
    pub audit_events_deleted: usize,
    pub sessions_deleted: usize,
}

impl Store {
    /// Open (or create) an unencrypted database at `path` and apply migrations.
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path).map_err(storage_err)?;
        Self::from_connection(conn, None)
    }

    /// Open (or create) a SQLCipher-encrypted database at `path`.
    ///
    /// `key_hex` must be exactly 64 hexadecimal characters (32-byte key).
    pub fn open_encrypted(path: &Path, key_hex: &str) -> Result<Self> {
        let key = validate_db_key(key_hex)?;
        let conn = Connection::open(path).map_err(storage_err)?;
        Self::from_connection(conn, Some(key))
    }

    /// Open an in-memory database (tests and ephemeral deployments).
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory().map_err(storage_err)?;
        Self::from_connection(conn, None)
    }

    fn from_connection(conn: Connection, key: Option<String>) -> Result<Self> {
        conn.busy_timeout(Duration::from_secs(5))
            .map_err(storage_err)?;
        if let Some(key) = key.as_deref() {
            apply_db_key(&conn, key)?;
        }
        conn.execute_batch(SCHEMA).map_err(storage_err)?;
        Ok(Self {
            conn: Mutex::new(conn),
            key,
        })
    }

    /// Whether this store uses database encryption at rest.
    pub fn is_encrypted(&self) -> bool {
        self.key.is_some()
    }

    /// Create a consistent online backup at `path` (refusing to overwrite).
    pub fn backup_to(&self, path: &Path) -> Result<()> {
        if path.exists() {
            return Err(RssError::Conflict(format!(
                "backup destination '{}' already exists",
                path.display()
            )));
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() && !parent.is_dir() {
                return Err(RssError::InvalidInput(format!(
                    "backup parent directory '{}' does not exist",
                    parent.display()
                )));
            }
        }
        let conn = self.lock()?;
        let mut destination = Connection::open(path).map_err(storage_err)?;
        destination
            .busy_timeout(Duration::from_secs(5))
            .map_err(storage_err)?;
        if let Some(key) = self.key.as_deref() {
            apply_db_key(&destination, key)?;
        }
        let backup = Backup::new(&conn, &mut destination).map_err(storage_err)?;
        backup
            .run_to_completion(100, Duration::from_millis(5), None)
            .map_err(storage_err)?;
        drop(backup);
        Ok(())
    }

    fn lock(&self) -> Result<MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|_| RssError::Storage("database lock poisoned".into()))
    }

    /// Ensure an owner token exists for the default organization matching
    /// `bootstrap_token`. Repeated calls with the same token are idempotent.
    pub fn bootstrap_admin(&self, bootstrap_token: &str) -> Result<BootstrapInfo> {
        validate_secret_token(bootstrap_token)?;
        let hash = hash_token(bootstrap_token);
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(storage_err)?;
        let existing: Option<(String, String)> = tx
            .query_row(
                "SELECT id, org_id FROM api_tokens WHERE token_hash = ?1",
                params![hash],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(storage_err)?;
        if let Some((token_id, org_id)) = existing {
            return Ok(BootstrapInfo { org_id, token_id });
        }
        let org_id = format!("org-{}", Uuid::new_v4().simple());
        let token_id = format!("tok-{}", Uuid::new_v4().simple());
        let now = now_rfc3339();
        tx.execute(
            "INSERT INTO organizations (id, name, created_at) VALUES (?1, ?2, ?3)",
            params![org_id, "default", now],
        )
        .map_err(storage_err)?;
        tx.execute(
            "INSERT INTO api_tokens (id, token_hash, org_id, project_id, role, expires_at, revoked_at, created_at)
             VALUES (?1, ?2, ?3, NULL, 'owner', NULL, NULL, ?4)",
            params![token_id, hash, org_id, now],
        )
        .map_err(storage_err)?;
        tx.commit().map_err(storage_err)?;
        Ok(BootstrapInfo { org_id, token_id })
    }

    /// Create a user API token. Raw token is returned once and never stored.
    pub fn create_user_token(
        &self,
        org_id: &str,
        project_id: Option<&str>,
        role: Role,
        expires_at: Option<i64>,
    ) -> Result<IssuedToken> {
        let conn = self.lock()?;
        let org_exists: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM organizations WHERE id = ?1)",
                params![org_id],
                |row| row.get(0),
            )
            .map_err(storage_err)?;
        if !org_exists {
            return Err(RssError::NotFound("organization not found".into()));
        }
        if let Some(project_id) = project_id {
            let project = self.get_project_with_conn(&conn, org_id, project_id)?;
            if project.is_none() {
                return Err(RssError::NotFound("project not found".into()));
            }
        }
        let token = generate_token("pat");
        let hash = hash_token(&token);
        let token_id = format!("tok-{}", Uuid::new_v4().simple());
        let now = now_rfc3339();
        conn.execute(
            "INSERT INTO api_tokens (id, token_hash, org_id, project_id, role, expires_at, revoked_at, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, ?7)",
            params![
                token_id,
                hash,
                org_id,
                project_id,
                role.as_str(),
                expires_at,
                now
            ],
        )
        .map_err(storage_err)?;
        Ok(IssuedToken {
            token,
            token_id,
            org_id: org_id.to_string(),
        })
    }

    /// Revoke a user API token within an organization and optional project scope.
    pub fn revoke_user_token(
        &self,
        org_id: &str,
        project_scope: Option<&str>,
        token_id: &str,
    ) -> Result<()> {
        let conn = self.lock()?;
        let scope_filter = project_scope.unwrap_or_default();
        let changed = conn
            .execute(
                "UPDATE api_tokens SET revoked_at = ?1
                 WHERE id = ?2 AND org_id = ?3 AND (?4 = '' OR project_id = ?4)
                   AND revoked_at IS NULL",
                params![now_rfc3339(), token_id, org_id, scope_filter],
            )
            .map_err(storage_err)?;
        if changed == 0 {
            return Err(RssError::NotFound("token not found".into()));
        }
        Ok(())
    }

    /// Authenticate a user bearer token.
    pub fn authenticate_user(&self, token: &str) -> Result<Option<UserAuth>> {
        if token.is_empty() || token.len() > 512 {
            return Ok(None);
        }
        let hash = hash_token(token);
        let conn = self.lock()?;
        let row: Option<AuthRow> = conn
            .query_row(
                "SELECT id, org_id, project_id, role, expires_at
                 FROM api_tokens WHERE token_hash = ?1 AND revoked_at IS NULL",
                params![hash],
                |row| {
                    Ok(AuthRow {
                        token_id: row.get(0)?,
                        org_id: row.get(1)?,
                        project_id: row.get(2)?,
                        role: row.get(3)?,
                        expires_at: row.get(4)?,
                    })
                },
            )
            .optional()
            .map_err(storage_err)?;
        let Some(AuthRow {
            token_id,
            org_id,
            project_id,
            role,
            expires_at,
        }) = row
        else {
            return Ok(None);
        };
        if let Some(expires_at) = expires_at {
            if expires_at <= unix_now() {
                return Ok(None);
            }
        }
        let Some(role) = Role::parse(&role) else {
            return Ok(None);
        };
        Ok(Some(UserAuth {
            token_id,
            org_id,
            project_id,
            role,
            kind: AuthKind::Token,
            user_id: None,
            email: None,
        }))
    }

    /// Create a project within the organization, enforcing the quota.
    pub fn create_project_limited(
        &self,
        org_id: &str,
        name: &str,
        description: Option<&str>,
        max_projects: usize,
    ) -> Result<ApiProject> {
        let name = name.trim();
        if name.is_empty() || name.chars().count() > 128 || name.chars().any(char::is_control) {
            return Err(RssError::InvalidInput(
                "project name must be 1-128 printable characters".into(),
            ));
        }
        if let Some(description) = description {
            if description.chars().count() > 1024 || description.chars().any(char::is_control) {
                return Err(RssError::InvalidInput(
                    "project description must be at most 1024 printable characters".into(),
                ));
            }
        }
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(storage_err)?;
        let count: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM projects WHERE org_id = ?1",
                params![org_id],
                |row| row.get(0),
            )
            .map_err(storage_err)?;
        if count as usize >= max_projects {
            return Err(RssError::LimitExceeded(format!(
                "project quota exceeded (maximum {max_projects} projects per organization)"
            )));
        }
        let project = ApiProject {
            id: format!("proj-{}", Uuid::new_v4().simple()),
            name: name.to_string(),
            description: description.map(str::to_string),
            created_at: now_rfc3339(),
        };
        tx.execute(
            "INSERT INTO projects (id, org_id, name, description, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                project.id,
                org_id,
                project.name,
                project.description,
                project.created_at
            ],
        )
        .map_err(storage_err)?;
        tx.commit().map_err(storage_err)?;
        Ok(project)
    }

    /// Fetch a project scoped to its organization.
    pub fn get_project(&self, org_id: &str, project_id: &str) -> Result<Option<ApiProject>> {
        let conn = self.lock()?;
        self.get_project_with_conn(&conn, org_id, project_id)
    }

    fn get_project_with_conn(
        &self,
        conn: &Connection,
        org_id: &str,
        project_id: &str,
    ) -> Result<Option<ApiProject>> {
        conn.query_row(
            "SELECT id, name, description, created_at FROM projects
             WHERE id = ?1 AND org_id = ?2",
            params![project_id, org_id],
            |row| {
                Ok(ApiProject {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    description: row.get(2)?,
                    created_at: row.get(3)?,
                })
            },
        )
        .optional()
        .map_err(storage_err)
    }

    /// List projects visible to the token scope.
    pub fn list_projects(
        &self,
        org_id: &str,
        project_scope: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<(Vec<ApiProject>, bool)> {
        let conn = self.lock()?;
        let fetch = (limit + 1) as i64;
        let offset = offset as i64;
        let mut projects = Vec::new();
        if let Some(scope) = project_scope {
            let mut stmt = conn
                .prepare(
                    "SELECT id, name, description, created_at FROM projects
                     WHERE org_id = ?1 AND id = ?2 ORDER BY created_at ASC, id ASC
                     LIMIT ?3 OFFSET ?4",
                )
                .map_err(storage_err)?;
            let rows = stmt
                .query_map(params![org_id, scope, fetch, offset], map_project)
                .map_err(storage_err)?;
            for row in rows {
                projects.push(row.map_err(storage_err)?);
            }
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT id, name, description, created_at FROM projects
                     WHERE org_id = ?1 ORDER BY created_at ASC, id ASC
                     LIMIT ?2 OFFSET ?3",
                )
                .map_err(storage_err)?;
            let rows = stmt
                .query_map(params![org_id, fetch, offset], map_project)
                .map_err(storage_err)?;
            for row in rows {
                projects.push(row.map_err(storage_err)?);
            }
        }
        let has_more = projects.len() > limit;
        if has_more {
            projects.truncate(limit);
        }
        Ok((projects, has_more))
    }

    /// Create a queued URL scan job within quota.
    pub fn create_scan(
        &self,
        org_id: &str,
        project_id: &str,
        target_url: &str,
        options: &ScanCreateOptions,
        created_by: &str,
        max_active: usize,
    ) -> Result<ApiScanJob> {
        validate_scan_options(options)?;
        let redactor = Redactor::new();
        let target_display = redactor.redact_url(target_url);
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(storage_err)?;
        let project: Option<String> = tx
            .query_row(
                "SELECT id FROM projects WHERE id = ?1 AND org_id = ?2",
                params![project_id, org_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(storage_err)?;
        if project.is_none() {
            return Err(RssError::NotFound("project not found".into()));
        }
        let active: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM scan_jobs
                 WHERE org_id = ?1 AND project_id = ?2
                   AND status IN ('queued', 'validating', 'running')",
                params![org_id, project_id],
                |row| row.get(0),
            )
            .map_err(storage_err)?;
        if active as usize >= max_active {
            return Err(RssError::LimitExceeded(format!(
                "active scan quota exceeded (maximum {max_active} active scans per project)"
            )));
        }
        let id = format!("scan-{}", Uuid::new_v4().simple());
        let now = now_rfc3339();
        let options_json = serde_json::to_string(options)?;
        tx.execute(
            "INSERT INTO scan_jobs
             (id, org_id, project_id, kind, target_display, target_url, status, options_json,
              created_by, created_at)
             VALUES (?1, ?2, ?3, 'url', ?4, ?5, 'queued', ?6, ?7, ?8)",
            params![
                id,
                org_id,
                project_id,
                target_display,
                target_url,
                options_json,
                created_by,
                now
            ],
        )
        .map_err(storage_err)?;
        let job = query_scan_with_conn(&tx, org_id, &id)?
            .ok_or_else(|| RssError::Storage("created scan could not be read".into()))?;
        tx.commit().map_err(storage_err)?;
        Ok(job)
    }

    /// Fetch a scan job scoped to its organization.
    pub fn get_scan(&self, org_id: &str, scan_id: &str) -> Result<Option<ApiScanJob>> {
        let conn = self.lock()?;
        query_scan_with_conn(&conn, org_id, scan_id)
    }

    /// List scan jobs visible to the token scope.
    pub fn list_scans(
        &self,
        org_id: &str,
        project_scope: Option<&str>,
        project_filter: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<(Vec<ApiScanJob>, bool)> {
        if let (Some(scope), Some(filter)) = (project_scope, project_filter) {
            if scope != filter {
                return Ok((Vec::new(), false));
            }
        }
        let effective_project = project_filter.or(project_scope);
        let conn = self.lock()?;
        let fetch = (limit + 1) as i64;
        let offset = offset as i64;
        let mut jobs = Vec::new();
        if let Some(project_id) = effective_project {
            let mut stmt = conn
                .prepare(
                    "SELECT id, project_id, kind, target_display, status, created_at, started_at,
                            completed_at, findings_count, error, summary_json, options_json
                     FROM scan_jobs
                     WHERE org_id = ?1 AND project_id = ?2
                     ORDER BY created_at DESC, id ASC LIMIT ?3 OFFSET ?4",
                )
                .map_err(storage_err)?;
            let rows = stmt
                .query_map(params![org_id, project_id, fetch, offset], map_scan)
                .map_err(storage_err)?;
            for row in rows {
                jobs.push(row.map_err(storage_err)?);
            }
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT id, project_id, kind, target_display, status, created_at, started_at,
                            completed_at, findings_count, error, summary_json, options_json
                     FROM scan_jobs
                     WHERE org_id = ?1
                     ORDER BY created_at DESC, id ASC LIMIT ?2 OFFSET ?3",
                )
                .map_err(storage_err)?;
            let rows = stmt
                .query_map(params![org_id, fetch, offset], map_scan)
                .map_err(storage_err)?;
            for row in rows {
                jobs.push(row.map_err(storage_err)?);
            }
        }
        let has_more = jobs.len() > limit;
        if has_more {
            jobs.truncate(limit);
        }
        Ok((jobs, has_more))
    }

    /// Cancel a non-terminal scan job.
    pub fn cancel_scan(&self, org_id: &str, scan_id: &str) -> Result<ApiScanJob> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(storage_err)?;
        let existing = query_scan_with_conn(&tx, org_id, scan_id)?
            .ok_or_else(|| RssError::NotFound("scan not found".into()))?;
        if existing.status.is_terminal() {
            return Err(RssError::Conflict(format!(
                "scan is already in terminal status '{}'",
                existing.status
            )));
        }
        tx.execute(
            "UPDATE scan_jobs SET status = 'cancelled', completed_at = ?1
             WHERE id = ?2 AND org_id = ?3",
            params![now_rfc3339(), scan_id, org_id],
        )
        .map_err(storage_err)?;
        let job = query_scan_with_conn(&tx, org_id, scan_id)?
            .ok_or_else(|| RssError::Storage("cancelled scan could not be read".into()))?;
        tx.commit().map_err(storage_err)?;
        Ok(job)
    }

    /// Enroll a new agent scoped to one project.
    pub fn create_agent_limited(
        &self,
        org_id: &str,
        project_id: &str,
        name: &str,
        max_agents: usize,
    ) -> Result<(ApiAgent, String)> {
        let name = name.trim();
        if name.is_empty() || name.chars().count() > 128 || name.chars().any(char::is_control) {
            return Err(RssError::InvalidInput(
                "agent name must be 1-128 printable characters".into(),
            ));
        }
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(storage_err)?;
        let project: Option<String> = tx
            .query_row(
                "SELECT id FROM projects WHERE id = ?1 AND org_id = ?2",
                params![project_id, org_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(storage_err)?;
        if project.is_none() {
            return Err(RssError::NotFound("project not found".into()));
        }
        let count: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM agents
                 WHERE org_id = ?1 AND project_id = ?2 AND revoked_at IS NULL",
                params![org_id, project_id],
                |row| row.get(0),
            )
            .map_err(storage_err)?;
        if count as usize >= max_agents {
            return Err(RssError::LimitExceeded(format!(
                "agent quota exceeded (maximum {max_agents} active agents per project)"
            )));
        }
        let agent_id = format!("agent-{}", Uuid::new_v4().simple());
        let token = generate_token("agt");
        let hash = hash_token(&token);
        let now = now_rfc3339();
        tx.execute(
            "INSERT INTO agents
             (id, org_id, project_id, name, token_hash, active, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6)",
            params![agent_id, org_id, project_id, name, hash, now],
        )
        .map_err(storage_err)?;
        let agent = query_agent_with_conn(&tx, org_id, &agent_id)?
            .ok_or_else(|| RssError::Storage("created agent could not be read".into()))?;
        tx.commit().map_err(storage_err)?;
        Ok((agent, token))
    }

    /// Authenticate an agent bearer token.
    pub fn authenticate_agent(&self, token: &str) -> Result<Option<AgentAuth>> {
        if token.is_empty() || token.len() > 512 {
            return Ok(None);
        }
        let hash = hash_token(token);
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, org_id, project_id FROM agents
             WHERE token_hash = ?1 AND active = 1 AND revoked_at IS NULL",
            params![hash],
            |row| {
                Ok(AgentAuth {
                    agent_id: row.get(0)?,
                    org_id: row.get(1)?,
                    project_id: row.get(2)?,
                })
            },
        )
        .optional()
        .map_err(storage_err)
    }

    /// List agents in the token scope (never includes tokens).
    pub fn list_agents(
        &self,
        org_id: &str,
        project_scope: Option<&str>,
        project_filter: Option<&str>,
    ) -> Result<Vec<ApiAgent>> {
        if let (Some(scope), Some(filter)) = (project_scope, project_filter) {
            if scope != filter {
                return Ok(Vec::new());
            }
        }
        let effective_project = project_filter.or(project_scope);
        let conn = self.lock()?;
        let mut agents = Vec::new();
        if let Some(project_id) = effective_project {
            let mut stmt = conn
                .prepare(
                    "SELECT id, project_id, name, active, created_at, last_seen_at, revoked_at
                     FROM agents WHERE org_id = ?1 AND project_id = ?2
                     ORDER BY created_at ASC, id ASC",
                )
                .map_err(storage_err)?;
            let rows = stmt
                .query_map(params![org_id, project_id], map_agent)
                .map_err(storage_err)?;
            for row in rows {
                agents.push(row.map_err(storage_err)?);
            }
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT id, project_id, name, active, created_at, last_seen_at, revoked_at
                     FROM agents WHERE org_id = ?1 ORDER BY created_at ASC, id ASC",
                )
                .map_err(storage_err)?;
            let rows = stmt
                .query_map(params![org_id], map_agent)
                .map_err(storage_err)?;
            for row in rows {
                agents.push(row.map_err(storage_err)?);
            }
        }
        Ok(agents)
    }

    /// Fetch an agent scoped to its organization.
    pub fn get_agent(&self, org_id: &str, agent_id: &str) -> Result<Option<ApiAgent>> {
        let conn = self.lock()?;
        query_agent_with_conn(&conn, org_id, agent_id)
    }

    /// Revoke an agent by id (organization-scoped).
    pub fn revoke_agent(&self, org_id: &str, agent_id: &str) -> Result<ApiAgent> {
        let conn = self.lock()?;
        let now = now_rfc3339();
        let changed = conn
            .execute(
                "UPDATE agents SET active = 0, revoked_at = COALESCE(revoked_at, ?1)
                 WHERE id = ?2 AND org_id = ?3",
                params![now, agent_id, org_id],
            )
            .map_err(storage_err)?;
        if changed == 0 {
            return Err(RssError::NotFound("agent not found".into()));
        }
        query_agent_with_conn(&conn, org_id, agent_id)?
            .ok_or_else(|| RssError::NotFound("agent not found".into()))
    }

    /// Revoke the authenticated agent's own credentials.
    pub fn revoke_agent_self(&self, agent_id: &str) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE agents SET active = 0, revoked_at = COALESCE(revoked_at, ?1) WHERE id = ?2",
            params![now_rfc3339(), agent_id],
        )
        .map_err(storage_err)?;
        Ok(())
    }

    /// Record an agent heartbeat.
    pub fn touch_agent(&self, agent: &AgentAuth) -> Result<String> {
        let conn = self.lock()?;
        let now = now_rfc3339();
        let changed = conn
            .execute(
                "UPDATE agents SET last_seen_at = ?1
                 WHERE id = ?2 AND org_id = ?3 AND active = 1 AND revoked_at IS NULL",
                params![now, agent.agent_id, agent.org_id],
            )
            .map_err(storage_err)?;
        if changed == 0 {
            return Err(RssError::Unauthorized("agent is not active".into()));
        }
        Ok(now)
    }

    /// Claim the oldest queued scan job for the agent's project.
    pub fn claim_job(&self, agent: &AgentAuth) -> Result<Option<(ApiScanJob, String)>> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(storage_err)?;
        let candidate: Option<(String, Option<String>)> = tx
            .query_row(
                "SELECT id, target_url FROM scan_jobs
                 WHERE org_id = ?1 AND project_id = ?2 AND status = 'queued'
                 ORDER BY created_at ASC, id ASC LIMIT 1",
                params![agent.org_id, agent.project_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(storage_err)?;
        let Some((scan_id, target_url)) = candidate else {
            return Ok(None);
        };
        let Some(target_url) = target_url else {
            return Err(RssError::Storage(
                "queued URL scan is missing its target URL".into(),
            ));
        };
        tx.execute(
            "UPDATE scan_jobs
             SET status = 'running', started_at = COALESCE(started_at, ?1), claimed_by = ?2
             WHERE id = ?3 AND org_id = ?4 AND status = 'queued'",
            params![now_rfc3339(), agent.agent_id, scan_id, agent.org_id],
        )
        .map_err(storage_err)?;
        let job = query_scan_with_conn(&tx, &agent.org_id, &scan_id)?
            .ok_or_else(|| RssError::Storage("claimed scan could not be read".into()))?;
        tx.commit().map_err(storage_err)?;
        Ok(Some((job, target_url)))
    }

    /// Submit a redacted scan report for a claimed URL job.
    pub fn submit_report(
        &self,
        agent: &AgentAuth,
        scan_id: &str,
        report: ScanReport,
        max_findings: usize,
        max_report_bytes: usize,
    ) -> Result<ApiScanJob> {
        if report.scan_id != scan_id {
            return Err(RssError::InvalidInput(
                "report scan_id does not match the claimed scan".into(),
            ));
        }
        if !matches!(report.target, ScanTarget::Url { .. }) {
            return Err(RssError::InvalidInput(
                "URL scan report must target a URL".into(),
            ));
        }
        if !report.status.is_terminal() {
            return Err(RssError::InvalidInput(
                "report status must be a terminal scan status".into(),
            ));
        }
        if report.findings.len() > max_findings {
            return Err(RssError::LimitExceeded(format!(
                "report exceeds the maximum of {max_findings} findings"
            )));
        }
        let mut sanitized = report;
        sanitize_report_for_cloud(&mut sanitized);
        let report_json = serde_json::to_string(&sanitized)?;
        if report_json.len() > max_report_bytes {
            return Err(RssError::LimitExceeded(format!(
                "report exceeds the maximum size of {max_report_bytes} bytes"
            )));
        }
        let summary_json = serde_json::to_string(&sanitized.summary)?;
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(storage_err)?;
        let existing: Option<(String, Option<String>, String, String)> = tx
            .query_row(
                "SELECT project_id, claimed_by, kind, status FROM scan_jobs
                 WHERE id = ?1 AND org_id = ?2",
                params![scan_id, agent.org_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .map_err(storage_err)?;
        let Some((project_id, claimed_by, kind, status)) = existing else {
            return Err(RssError::NotFound("scan not found".into()));
        };
        if project_id != agent.project_id {
            return Err(RssError::NotFound("scan not found".into()));
        }
        if claimed_by.as_deref() != Some(agent.agent_id.as_str()) {
            return Err(RssError::Forbidden(
                "scan was not claimed by this agent".into(),
            ));
        }
        if kind != "url" {
            return Err(RssError::Conflict(
                "only URL jobs accept claimed reports".into(),
            ));
        }
        if status != "running" {
            return Err(RssError::Conflict(format!(
                "scan is not running (current status: {status})"
            )));
        }
        tx.execute(
            "UPDATE scan_jobs
             SET status = ?1, completed_at = ?2, findings_count = ?3, summary_json = ?4,
                 report_json = ?5, error = NULL
             WHERE id = ?6 AND org_id = ?7",
            params![
                sanitized.status.as_str(),
                now_rfc3339(),
                sanitized.findings.len() as i64,
                summary_json,
                report_json,
                scan_id,
                agent.org_id
            ],
        )
        .map_err(storage_err)?;
        replace_findings(
            &tx,
            &agent.org_id,
            &project_id,
            scan_id,
            &sanitized.findings,
        )?;
        let job = query_scan_with_conn(&tx, &agent.org_id, scan_id)?
            .ok_or_else(|| RssError::Storage("updated scan could not be read".into()))?;
        tx.commit().map_err(storage_err)?;
        Ok(job)
    }

    /// Mark a claimed scan job as failed without storing a report.
    pub fn fail_scan(
        &self,
        agent: &AgentAuth,
        scan_id: &str,
        error_message: &str,
    ) -> Result<ApiScanJob> {
        let raw = error_message.trim();
        if raw.is_empty() || raw.chars().count() > 512 || raw.chars().any(char::is_control) {
            return Err(RssError::InvalidInput(
                "agent error message must be 1-512 printable characters".into(),
            ));
        }
        let safe = Redactor::new().redact_text(raw);
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(storage_err)?;
        let existing: Option<(String, Option<String>, String)> = tx
            .query_row(
                "SELECT project_id, claimed_by, status FROM scan_jobs
                 WHERE id = ?1 AND org_id = ?2",
                params![scan_id, agent.org_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(storage_err)?;
        let Some((project_id, claimed_by, status)) = existing else {
            return Err(RssError::NotFound("scan not found".into()));
        };
        if project_id != agent.project_id {
            return Err(RssError::NotFound("scan not found".into()));
        }
        if claimed_by.as_deref() != Some(agent.agent_id.as_str()) {
            return Err(RssError::Forbidden(
                "scan was not claimed by this agent".into(),
            ));
        }
        if status != "running" {
            return Err(RssError::Conflict(format!(
                "scan is not running (current status: {status})"
            )));
        }
        tx.execute(
            "UPDATE scan_jobs
             SET status = 'failed', completed_at = ?1, error = ?2
             WHERE id = ?3 AND org_id = ?4",
            params![now_rfc3339(), safe, scan_id, agent.org_id],
        )
        .map_err(storage_err)?;
        let job = query_scan_with_conn(&tx, &agent.org_id, scan_id)?
            .ok_or_else(|| RssError::Storage("failed scan could not be read".into()))?;
        tx.commit().map_err(storage_err)?;
        Ok(job)
    }

    /// Import an agent-run local repository scan report (redacted, no source).
    pub fn import_scan_report(
        &self,
        agent: &AgentAuth,
        report: ScanReport,
        max_findings: usize,
        max_report_bytes: usize,
    ) -> Result<ApiScanJob> {
        validate_scan_id(&report.scan_id)?;
        if report.schema_version != rss_core::version::SCHEMA_VERSION {
            return Err(RssError::InvalidInput(format!(
                "unsupported report schema version '{}'",
                report.schema_version
            )));
        }
        if !report.status.is_terminal() {
            return Err(RssError::InvalidInput(
                "report status must be a terminal scan status".into(),
            ));
        }
        if !matches!(report.target, ScanTarget::Repository { .. }) {
            return Err(RssError::InvalidInput(
                "agent import accepts local repository reports only".into(),
            ));
        }
        if report.findings.len() > max_findings {
            return Err(RssError::LimitExceeded(format!(
                "report exceeds the maximum of {max_findings} findings"
            )));
        }
        let mut sanitized = report;
        sanitize_report_for_cloud(&mut sanitized);
        let target_display = match &sanitized.target {
            ScanTarget::Repository { path } => path.clone(),
            ScanTarget::Url { url } => Redactor::new().redact_url(url),
        };
        let report_json = serde_json::to_string(&sanitized)?;
        if report_json.len() > max_report_bytes {
            return Err(RssError::LimitExceeded(format!(
                "report exceeds the maximum size of {max_report_bytes} bytes"
            )));
        }
        let summary_json = serde_json::to_string(&sanitized.summary)?;
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(storage_err)?;
        let exists: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM scan_jobs WHERE id = ?1)",
                params![sanitized.scan_id],
                |row| row.get(0),
            )
            .map_err(storage_err)?;
        if exists {
            return Err(RssError::Conflict(
                "a scan with this id already exists".into(),
            ));
        }
        let now = now_rfc3339();
        let started_at = if sanitized.started_at.is_empty() {
            now.clone()
        } else {
            sanitized.started_at.clone()
        };
        let completed_at = if sanitized.completed_at.is_empty() {
            now.clone()
        } else {
            sanitized.completed_at.clone()
        };
        tx.execute(
            "INSERT INTO scan_jobs
             (id, org_id, project_id, kind, target_display, target_url, status, options_json,
              created_by, claimed_by, created_at, started_at, completed_at, findings_count,
              error, summary_json, report_json)
             VALUES (?1, ?2, ?3, 'repository', ?4, NULL, ?5, '{}', ?6, ?6, ?7, ?8, ?9, ?10,
                     NULL, ?11, ?12)",
            params![
                sanitized.scan_id,
                agent.org_id,
                agent.project_id,
                target_display,
                sanitized.status.as_str(),
                agent.agent_id,
                now,
                started_at,
                completed_at,
                sanitized.findings.len() as i64,
                summary_json,
                report_json
            ],
        )
        .map_err(storage_err)?;
        replace_findings(
            &tx,
            &agent.org_id,
            &agent.project_id,
            &sanitized.scan_id,
            &sanitized.findings,
        )?;
        let job = query_scan_with_conn(&tx, &agent.org_id, &sanitized.scan_id)?
            .ok_or_else(|| RssError::Storage("imported scan could not be read".into()))?;
        tx.commit().map_err(storage_err)?;
        Ok(job)
    }

    /// Store a separate explicit source upload for a repository scan previously
    /// imported by the same agent. Source files are bounded and path-validated.
    pub fn store_agent_source(
        &self,
        agent: &AgentAuth,
        scan_id: &str,
        files: &[ApiSourceFile],
        max_files: usize,
        max_chars: usize,
    ) -> Result<ApiSourceUpload> {
        if files.is_empty() || files.len() > max_files {
            return Err(RssError::LimitExceeded(format!(
                "source upload must contain between 1 and {max_files} files"
            )));
        }
        let mut total_chars = 0usize;
        for file in files {
            validate_source_path(&file.path)?;
            if file.content.contains('\0') {
                return Err(RssError::InvalidInput(
                    "source file content must not contain NUL bytes".into(),
                ));
            }
            total_chars = total_chars.saturating_add(file.content.chars().count());
            if total_chars > max_chars {
                return Err(RssError::LimitExceeded(format!(
                    "source upload exceeds the maximum of {max_chars} characters"
                )));
            }
        }
        let files_json = serde_json::to_string(files)?;
        let uploaded_at = now_rfc3339();
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(storage_err)?;
        let existing: Option<(String, Option<String>, String, String)> = tx
            .query_row(
                "SELECT project_id, claimed_by, kind, status FROM scan_jobs
                 WHERE id = ?1 AND org_id = ?2",
                params![scan_id, agent.org_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .map_err(storage_err)?;
        let Some((project_id, claimed_by, kind, _status)) = existing else {
            return Err(RssError::NotFound("scan not found".into()));
        };
        if project_id != agent.project_id {
            return Err(RssError::NotFound("scan not found".into()));
        }
        if kind != "repository" {
            return Err(RssError::Conflict(
                "source upload is accepted only for imported repository scans".into(),
            ));
        }
        if claimed_by.as_deref() != Some(agent.agent_id.as_str()) {
            return Err(RssError::Forbidden(
                "source upload is only permitted for the agent that imported the scan".into(),
            ));
        }
        let already: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM agent_sources WHERE org_id = ?1 AND scan_id = ?2)",
                params![agent.org_id, scan_id],
                |row| row.get(0),
            )
            .map_err(storage_err)?;
        if already {
            return Err(RssError::Conflict(
                "source was already uploaded for this scan".into(),
            ));
        }
        tx.execute(
            "INSERT INTO agent_sources
             (org_id, project_id, scan_id, agent_id, files_json, uploaded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                agent.org_id,
                agent.project_id,
                scan_id,
                agent.agent_id,
                files_json,
                uploaded_at
            ],
        )
        .map_err(storage_err)?;
        tx.commit().map_err(storage_err)?;
        Ok(ApiSourceUpload {
            scan_id: scan_id.to_string(),
            files_count: files.len(),
            total_chars,
            uploaded_at,
        })
    }

    /// List findings with scope, filters and pagination.
    pub fn list_findings(
        &self,
        org_id: &str,
        project_scope: Option<&str>,
        filters: &FindingFilters,
        limit: usize,
        offset: usize,
    ) -> Result<(Vec<ApiFinding>, bool)> {
        let mut sql =
            String::from("SELECT finding_json, scan_id, project_id FROM findings WHERE org_id = ?");
        let mut params_vec: Vec<SqlValue> = vec![SqlValue::Text(org_id.to_string())];
        if let Some(scope) = project_scope {
            sql.push_str(" AND project_id = ?");
            params_vec.push(SqlValue::Text(scope.to_string()));
        }
        if let Some(project_id) = &filters.project_id {
            sql.push_str(" AND project_id = ?");
            params_vec.push(SqlValue::Text(project_id.clone()));
        }
        if let Some(scan_id) = &filters.scan_id {
            sql.push_str(" AND scan_id = ?");
            params_vec.push(SqlValue::Text(scan_id.clone()));
        }
        if let Some(severity) = filters.severity {
            sql.push_str(" AND severity = ?");
            params_vec.push(SqlValue::Text(severity.as_str().to_string()));
        }
        if let Some(category) = filters.category {
            sql.push_str(" AND category = ?");
            params_vec.push(SqlValue::Text(category.as_str().to_string()));
        }
        if let Some(status) = filters.status {
            sql.push_str(" AND status = ?");
            params_vec.push(SqlValue::Text(status.as_str().to_string()));
        }
        sql.push_str(" ORDER BY scan_id DESC, id ASC LIMIT ? OFFSET ?");
        params_vec.push(SqlValue::Integer((limit + 1) as i64));
        params_vec.push(SqlValue::Integer(offset as i64));

        let conn = self.lock()?;
        let mut stmt = conn.prepare(&sql).map_err(storage_err)?;
        let rows = stmt
            .query_map(params_from_iter(params_vec.iter()), |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .map_err(storage_err)?;
        let mut findings = Vec::new();
        for row in rows {
            let (finding_json, scan_id, project_id) = row.map_err(storage_err)?;
            let finding: Finding = serde_json::from_str(&finding_json)?;
            findings.push(ApiFinding::from_finding(&scan_id, &project_id, &finding));
        }
        let has_more = findings.len() > limit;
        if has_more {
            findings.truncate(limit);
        }
        Ok((findings, has_more))
    }

    /// Fetch the latest matching finding by id within scope.
    pub fn get_finding(
        &self,
        org_id: &str,
        project_scope: Option<&str>,
        finding_id: &str,
    ) -> Result<Option<ApiFinding>> {
        let conn = self.lock()?;
        let scope_filter = project_scope.unwrap_or_default();
        let row: Option<(String, String, String)> = conn
            .query_row(
                "SELECT finding_json, scan_id, project_id FROM findings
                 WHERE org_id = ?1 AND id = ?2 AND (?3 = '' OR project_id = ?3)
                 ORDER BY rowid DESC LIMIT 1",
                params![org_id, finding_id, scope_filter],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(storage_err)?;
        let Some((finding_json, scan_id, project_id)) = row else {
            return Ok(None);
        };
        let finding: Finding = serde_json::from_str(&finding_json)?;
        Ok(Some(ApiFinding::from_finding(
            &scan_id,
            &project_id,
            &finding,
        )))
    }

    /// Update the workflow status of the latest matching finding.
    pub fn update_finding_status(
        &self,
        org_id: &str,
        project_scope: Option<&str>,
        finding_id: &str,
        status: FindingStatus,
    ) -> Result<ApiFinding> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(storage_err)?;
        let scope_filter = project_scope.unwrap_or_default();
        let row: Option<(i64, String, String, String)> = tx
            .query_row(
                "SELECT rowid, finding_json, scan_id, project_id FROM findings
                 WHERE org_id = ?1 AND id = ?2 AND (?3 = '' OR project_id = ?3)
                 ORDER BY rowid DESC LIMIT 1",
                params![org_id, finding_id, scope_filter],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .map_err(storage_err)?;
        let Some((rowid, finding_json, scan_id, project_id)) = row else {
            return Err(RssError::NotFound("finding not found".into()));
        };
        let mut finding: Finding = serde_json::from_str(&finding_json)?;
        finding.status = status;
        let updated_json = serde_json::to_string(&finding)?;
        tx.execute(
            "UPDATE findings SET status = ?1, finding_json = ?2 WHERE rowid = ?3",
            params![status.as_str(), updated_json, rowid],
        )
        .map_err(storage_err)?;
        tx.commit().map_err(storage_err)?;
        Ok(ApiFinding::from_finding(&scan_id, &project_id, &finding))
    }

    /// Retrieve a stored scan report, overlaying current finding statuses.
    pub fn get_scan_report(
        &self,
        org_id: &str,
        project_scope: Option<&str>,
        scan_id: &str,
    ) -> Result<Option<ScanReport>> {
        let conn = self.lock()?;
        let scope_filter = project_scope.unwrap_or_default();
        let report_json: Option<Option<String>> = conn
            .query_row(
                "SELECT report_json FROM scan_jobs
                 WHERE id = ?1 AND org_id = ?2 AND (?3 = '' OR project_id = ?3)",
                params![scan_id, org_id, scope_filter],
                |row| row.get(0),
            )
            .optional()
            .map_err(storage_err)?;
        let Some(Some(report_json)) = report_json else {
            return Ok(None);
        };
        let mut report: ScanReport = serde_json::from_str(&report_json)?;
        let mut stmt = conn
            .prepare("SELECT id, status FROM findings WHERE org_id = ?1 AND scan_id = ?2")
            .map_err(storage_err)?;
        let statuses = stmt
            .query_map(params![org_id, scan_id], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(storage_err)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(storage_err)?;
        for (id, status_text) in statuses {
            if let Ok(status) = status_text.parse::<FindingStatus>() {
                if let Some(finding) = report.findings.iter_mut().find(|item| item.id == id) {
                    finding.status = status;
                }
            }
        }
        report.redact_in_place(&Redactor::new());
        Ok(Some(report))
    }

    /// Insert an audit event. Sensitive text is redacted before storage.
    pub fn audit(
        &self,
        org_id: &str,
        project_id: Option<&str>,
        actor: &str,
        action: &str,
        resource: Option<&str>,
        outcome: &str,
    ) -> Result<()> {
        let redactor = Redactor::new();
        let action = truncate_chars(&redactor.redact_text(action), 128);
        let actor = truncate_chars(&redactor.redact_text(actor), 128);
        let resource = resource.map(|value| truncate_chars(&redactor.redact_text(value), 256));
        let outcome = truncate_chars(&redactor.redact_text(outcome), 64);
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO audit_events
             (org_id, project_id, actor, action, resource, outcome, timestamp)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                org_id,
                project_id,
                actor,
                action,
                resource,
                outcome,
                now_rfc3339()
            ],
        )
        .map_err(storage_err)?;
        Ok(())
    }

    /// List audit events within the token's project scope.
    pub fn list_audit(
        &self,
        org_id: &str,
        project_scope: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<(Vec<AuditEvent>, bool)> {
        let conn = self.lock()?;
        let scope_filter = project_scope.unwrap_or_default();
        let mut stmt = conn
            .prepare(
                "SELECT id, project_id, actor, action, resource, outcome, timestamp
                 FROM audit_events
                 WHERE org_id = ?1 AND (?2 = '' OR project_id = ?2)
                 ORDER BY id DESC LIMIT ?3 OFFSET ?4",
            )
            .map_err(storage_err)?;
        let rows = stmt
            .query_map(
                params![org_id, scope_filter, (limit + 1) as i64, offset as i64],
                |row| {
                    Ok(AuditEvent {
                        id: row.get(0)?,
                        project_id: row.get(1)?,
                        actor: row.get(2)?,
                        action: row.get(3)?,
                        resource: row.get(4)?,
                        outcome: row.get(5)?,
                        timestamp: row.get(6)?,
                    })
                },
            )
            .map_err(storage_err)?;
        let mut events = Vec::new();
        for row in rows {
            events.push(row.map_err(storage_err)?);
        }
        let has_more = events.len() > limit;
        if has_more {
            events.truncate(limit);
        }
        Ok((events, has_more))
    }

    /// Create a user account in an organization.
    ///
    /// `password` is `None` for SSO-only accounts. Emails are normalized to
    /// lowercase and must be unique across the deployment.
    pub fn create_user(
        &self,
        org_id: &str,
        email: &str,
        password: Option<&str>,
        role: Role,
        project_id: Option<&str>,
    ) -> Result<ApiUser> {
        let email = normalize_email(email)?;
        let password_hash = match password {
            Some(password) => {
                validate_password(password)?;
                Some(hash_password(password)?)
            }
            None => None,
        };
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(storage_err)?;
        let org_exists: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM organizations WHERE id = ?1)",
                params![org_id],
                |row| row.get(0),
            )
            .map_err(storage_err)?;
        if !org_exists {
            return Err(RssError::NotFound("organization not found".into()));
        }
        if let Some(project_id) = project_id {
            let exists: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM projects WHERE id = ?1 AND org_id = ?2)",
                    params![project_id, org_id],
                    |row| row.get(0),
                )
                .map_err(storage_err)?;
            if !exists {
                return Err(RssError::NotFound("project not found".into()));
            }
        }
        let email_taken: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM users WHERE email = ?1)",
                params![email],
                |row| row.get(0),
            )
            .map_err(storage_err)?;
        if email_taken {
            return Err(RssError::Conflict(
                "a user with this email already exists".into(),
            ));
        }
        let user = ApiUser {
            id: format!("usr-{}", Uuid::new_v4().simple()),
            email,
            role,
            project_id: project_id.map(str::to_string),
            active: true,
            created_at: now_rfc3339(),
            disabled_at: None,
        };
        tx.execute(
            "INSERT INTO users
             (id, org_id, email, password_hash, role, project_id, active, created_at, disabled_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?7, NULL)",
            params![
                user.id,
                org_id,
                user.email,
                password_hash,
                user.role.as_str(),
                user.project_id,
                user.created_at
            ],
        )
        .map_err(storage_err)?;
        tx.commit().map_err(storage_err)?;
        Ok(user)
    }

    /// List users in an organization (owners only endpoint).
    pub fn list_users(&self, org_id: &str) -> Result<Vec<ApiUser>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, email, role, project_id, active, created_at, disabled_at
                 FROM users WHERE org_id = ?1 ORDER BY created_at ASC, id ASC",
            )
            .map_err(storage_err)?;
        let rows = stmt
            .query_map(params![org_id], map_user)
            .map_err(storage_err)?;
        let mut users = Vec::new();
        for row in rows {
            users.push(row.map_err(storage_err)?);
        }
        Ok(users)
    }

    /// Disable a user account and revoke its active interactive sessions.
    pub fn disable_user(&self, org_id: &str, user_id: &str) -> Result<ApiUser> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(storage_err)?;
        let now = now_rfc3339();
        let changed = tx
            .execute(
                "UPDATE users SET active = 0, disabled_at = COALESCE(disabled_at, ?1)
                 WHERE id = ?2 AND org_id = ?3",
                params![now, user_id, org_id],
            )
            .map_err(storage_err)?;
        if changed == 0 {
            return Err(RssError::NotFound("user not found".into()));
        }
        tx.execute(
            "DELETE FROM user_sessions WHERE user_id = ?1",
            params![user_id],
        )
        .map_err(storage_err)?;
        let user = query_user_with_conn(&tx, org_id, user_id)?
            .ok_or_else(|| RssError::NotFound("user not found".into()))?;
        tx.commit().map_err(storage_err)?;
        Ok(user)
    }

    /// Authenticate email/password and create an interactive session.
    pub fn create_login_session(
        &self,
        email: &str,
        password: &str,
        ttl_seconds: u64,
    ) -> Result<Option<IssuedSession>> {
        let Ok(email) = normalize_email(email) else {
            return Ok(None);
        };
        if password.is_empty() || password.len() > 512 {
            return Ok(None);
        }
        let conn = self.lock()?;
        let row: Option<LoginRow> = conn
            .query_row(
                "SELECT id, org_id, project_id, role, password_hash, email, active
                 FROM users WHERE email = ?1",
                params![email],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                    ))
                },
            )
            .optional()
            .map_err(storage_err)?;
        let Some((user_id, org_id, project_id, role_text, password_hash, email, active)) = row
        else {
            return Ok(None);
        };
        if active == 0 {
            return Ok(None);
        }
        let Some(password_hash) = password_hash else {
            return Ok(None);
        };
        if !verify_password(&password_hash, password) {
            return Ok(None);
        }
        let Some(role) = Role::parse(&role_text) else {
            return Ok(None);
        };
        let token = generate_token("ses");
        let session_id = format!("ses-{}", Uuid::new_v4().simple());
        let expires_at =
            unix_now().saturating_add(i64::try_from(ttl_seconds.max(60)).unwrap_or(43_200));
        conn.execute(
            "INSERT INTO user_sessions (id, session_hash, user_id, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                session_id,
                hash_token(&token),
                user_id,
                now_rfc3339(),
                expires_at
            ],
        )
        .map_err(storage_err)?;
        let user = query_user_with_conn(&conn, &org_id, &user_id)?.unwrap_or(ApiUser {
            id: user_id.clone(),
            email: email.clone(),
            role,
            project_id: project_id.clone(),
            active: true,
            created_at: String::new(),
            disabled_at: None,
        });
        Ok(Some(IssuedSession {
            token,
            auth: UserAuth {
                token_id: session_id,
                org_id,
                project_id,
                role,
                kind: AuthKind::Session,
                user_id: Some(user_id),
                email: Some(email),
            },
            user,
            expires_at,
        }))
    }

    /// Authenticate an interactive session cookie token.
    pub fn authenticate_session(&self, token: &str) -> Result<Option<UserAuth>> {
        if token.is_empty() || token.len() > 512 {
            return Ok(None);
        }
        let hash = hash_token(token);
        let conn = self.lock()?;
        let row: Option<(String, String, Option<String>, String, String, String)> = conn
            .query_row(
                "SELECT s.id, u.org_id, u.project_id, u.role, u.id, u.email
                 FROM user_sessions s JOIN users u ON u.id = s.user_id
                 WHERE s.session_hash = ?1 AND s.expires_at > ?2 AND u.active = 1",
                params![hash, unix_now()],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            )
            .optional()
            .map_err(storage_err)?;
        let Some((session_id, org_id, project_id, role_text, user_id, email)) = row else {
            return Ok(None);
        };
        let Some(role) = Role::parse(&role_text) else {
            return Ok(None);
        };
        Ok(Some(UserAuth {
            token_id: session_id,
            org_id,
            project_id,
            role,
            kind: AuthKind::Session,
            user_id: Some(user_id),
            email: Some(email),
        }))
    }

    /// Revoke one interactive session by its raw cookie token.
    pub fn revoke_session(&self, token: &str) -> Result<bool> {
        if token.is_empty() || token.len() > 512 {
            return Ok(false);
        }
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "DELETE FROM user_sessions WHERE session_hash = ?1",
                params![hash_token(token)],
            )
            .map_err(storage_err)?;
        Ok(changed > 0)
    }

    /// Find a user by OIDC issuer/subject identity.
    pub fn find_oidc_user(&self, issuer: &str, subject: &str) -> Result<Option<ApiUser>> {
        let conn = self.lock()?;
        let row: Option<OidcUserRow> = conn
            .query_row(
                "SELECT u.id, u.email, u.role, u.project_id, u.active, u.created_at, u.disabled_at
                 FROM oidc_identities i JOIN users u ON u.id = i.user_id
                 WHERE i.issuer = ?1 AND i.subject = ?2",
                params![issuer, subject],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                    ))
                },
            )
            .optional()
            .map_err(storage_err)?;
        let Some((id, email, role_text, project_id, active, created_at, disabled_at)) = row else {
            return Ok(None);
        };
        let Some(role) = Role::parse(&role_text) else {
            return Ok(None);
        };
        Ok(Some(ApiUser {
            id,
            email,
            role,
            project_id,
            active: active != 0,
            created_at,
            disabled_at,
        }))
    }

    /// Find a user by normalized email.
    pub fn find_user_by_email(&self, email: &str) -> Result<Option<ApiUser>> {
        let Ok(email) = normalize_email(email) else {
            return Ok(None);
        };
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, email, role, project_id, active, created_at, disabled_at
             FROM users WHERE email = ?1",
            params![email],
            map_user,
        )
        .optional()
        .map_err(storage_err)
    }

    /// Link an OIDC identity to a user.
    pub fn link_oidc_identity(&self, user_id: &str, issuer: &str, subject: &str) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO oidc_identities (issuer, subject, user_id, created_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(issuer, subject) DO UPDATE SET user_id = excluded.user_id",
            params![issuer, subject, user_id, now_rfc3339()],
        )
        .map_err(storage_err)?;
        Ok(())
    }

    /// Create a session for an already authenticated user (e.g. OIDC).
    pub fn create_session_for_user(
        &self,
        org_id: &str,
        user_id: &str,
        ttl_seconds: u64,
    ) -> Result<Option<IssuedSession>> {
        let conn = self.lock()?;
        let user = query_user_with_conn(&conn, org_id, user_id)?;
        let Some(user) = user.filter(|user| user.active) else {
            return Ok(None);
        };
        let token = generate_token("ses");
        let session_id = format!("ses-{}", Uuid::new_v4().simple());
        let expires_at =
            unix_now().saturating_add(i64::try_from(ttl_seconds.max(60)).unwrap_or(43_200));
        conn.execute(
            "INSERT INTO user_sessions (id, session_hash, user_id, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                session_id,
                hash_token(&token),
                user.id,
                now_rfc3339(),
                expires_at
            ],
        )
        .map_err(storage_err)?;
        Ok(Some(IssuedSession {
            token,
            auth: UserAuth {
                token_id: session_id,
                org_id: org_id.to_string(),
                project_id: user.project_id.clone(),
                role: user.role,
                kind: AuthKind::Session,
                user_id: Some(user.id.clone()),
                email: Some(user.email.clone()),
            },
            user,
            expires_at,
        }))
    }

    /// Resolve the organization id for a user account.
    pub fn user_org_id(&self, user_id: &str) -> Result<Option<String>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT org_id FROM users WHERE id = ?1",
            params![user_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(storage_err)
    }

    /// Fetch one user within an organization.
    pub fn get_user(&self, org_id: &str, user_id: &str) -> Result<Option<ApiUser>> {
        let conn = self.lock()?;
        query_user_with_conn(&conn, org_id, user_id)
    }

    /// Return the first (bootstrap/default) organization id.
    pub fn first_organization_id(&self) -> Result<Option<String>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id FROM organizations ORDER BY created_at ASC, id ASC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(storage_err)
    }

    /// Create or rotate a domain verification challenge for a project.
    pub fn create_domain_challenge(
        &self,
        org_id: &str,
        project_id: &str,
        domain: &str,
    ) -> Result<ApiDomain> {
        let domain = normalize_domain(domain)?;
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(storage_err)?;
        let project: Option<String> = tx
            .query_row(
                "SELECT id FROM projects WHERE id = ?1 AND org_id = ?2",
                params![project_id, org_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(storage_err)?;
        if project.is_none() {
            return Err(RssError::NotFound("project not found".into()));
        }
        let existing: Option<(String, Option<String>, String)> = tx
            .query_row(
                "SELECT token, verified_at, created_at FROM project_domains
                 WHERE org_id = ?1 AND project_id = ?2 AND domain = ?3",
                params![org_id, project_id, domain],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(storage_err)?;
        let challenge = if let Some((token, verified_at, created_at)) = existing {
            if verified_at.is_some() {
                build_domain_challenge(domain, token, created_at, verified_at)
            } else {
                let token = generate_token("verify");
                let created_at = now_rfc3339();
                tx.execute(
                    "UPDATE project_domains SET token = ?1, created_at = ?2, verified_at = NULL
                     WHERE org_id = ?3 AND project_id = ?4 AND domain = ?5",
                    params![token, created_at, org_id, project_id, domain],
                )
                .map_err(storage_err)?;
                build_domain_challenge(domain, token, created_at, None)
            }
        } else {
            let token = generate_token("verify");
            let created_at = now_rfc3339();
            tx.execute(
                "INSERT INTO project_domains
                 (org_id, project_id, domain, token, created_at, verified_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, NULL)",
                params![org_id, project_id, domain, token, created_at],
            )
            .map_err(storage_err)?;
            build_domain_challenge(domain, token, created_at, None)
        };
        tx.commit().map_err(storage_err)?;
        Ok(challenge)
    }

    /// List domain verification challenges for a project.
    pub fn list_domains(&self, org_id: &str, project_id: &str) -> Result<Vec<ApiDomain>> {
        let conn = self.lock()?;
        let project_exists: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM projects WHERE id = ?1 AND org_id = ?2)",
                params![project_id, org_id],
                |row| row.get(0),
            )
            .map_err(storage_err)?;
        if !project_exists {
            return Err(RssError::NotFound("project not found".into()));
        }
        let mut stmt = conn
            .prepare(
                "SELECT domain, token, created_at, verified_at FROM project_domains
                 WHERE org_id = ?1 AND project_id = ?2 ORDER BY domain ASC",
            )
            .map_err(storage_err)?;
        let rows = stmt
            .query_map(params![org_id, project_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<String>>(3)?,
                ))
            })
            .map_err(storage_err)?;
        let mut domains = Vec::new();
        for row in rows {
            let (domain, token, created_at, verified_at) = row.map_err(storage_err)?;
            domains.push(build_domain_challenge(
                domain,
                token,
                created_at,
                verified_at,
            ));
        }
        Ok(domains)
    }

    /// Fetch one domain challenge.
    pub fn get_domain(
        &self,
        org_id: &str,
        project_id: &str,
        domain: &str,
    ) -> Result<Option<ApiDomain>> {
        let domain = normalize_domain(domain)?;
        let conn = self.lock()?;
        let row: Option<(String, String, Option<String>)> = conn
            .query_row(
                "SELECT token, created_at, verified_at FROM project_domains
                 WHERE org_id = ?1 AND project_id = ?2 AND domain = ?3",
                params![org_id, project_id, domain],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(storage_err)?;
        Ok(row.map(|(token, created_at, verified_at)| {
            build_domain_challenge(domain, token, created_at, verified_at)
        }))
    }

    /// Mark a domain challenge verified and return the updated record.
    pub fn mark_domain_verified(
        &self,
        org_id: &str,
        project_id: &str,
        domain: &str,
    ) -> Result<ApiDomain> {
        let domain = normalize_domain(domain)?;
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(storage_err)?;
        let existing: Option<(String, Option<String>, String)> = tx
            .query_row(
                "SELECT token, verified_at, created_at FROM project_domains
                 WHERE org_id = ?1 AND project_id = ?2 AND domain = ?3",
                params![org_id, project_id, domain],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(storage_err)?;
        let Some((token, verified_at, created_at)) = existing else {
            return Err(RssError::NotFound("domain challenge not found".into()));
        };
        let verified_at = if verified_at.is_some() {
            verified_at
        } else {
            let now = now_rfc3339();
            tx.execute(
                "UPDATE project_domains SET verified_at = ?1
                 WHERE org_id = ?2 AND project_id = ?3 AND domain = ?4",
                params![now, org_id, project_id, domain],
            )
            .map_err(storage_err)?;
            Some(now)
        };
        let challenge = build_domain_challenge(domain, token, created_at, verified_at);
        tx.commit().map_err(storage_err)?;
        Ok(challenge)
    }

    /// Delete a domain challenge; returns whether a row was removed.
    pub fn delete_domain(&self, org_id: &str, project_id: &str, domain: &str) -> Result<bool> {
        let domain = normalize_domain(domain)?;
        let conn = self.lock()?;
        let changed = conn
            .execute(
                "DELETE FROM project_domains WHERE org_id = ?1 AND project_id = ?2 AND domain = ?3",
                params![org_id, project_id, domain],
            )
            .map_err(storage_err)?;
        Ok(changed > 0)
    }

    /// Whether `host` is covered by a verified domain of the project.
    pub fn host_is_verified(&self, org_id: &str, project_id: &str, host: &str) -> Result<bool> {
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() {
            return Ok(false);
        }
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT domain FROM project_domains
                 WHERE org_id = ?1 AND project_id = ?2 AND verified_at IS NOT NULL",
            )
            .map_err(storage_err)?;
        let domains = stmt
            .query_map(params![org_id, project_id], |row| row.get::<_, String>(0))
            .map_err(storage_err)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(storage_err)?;
        Ok(domains
            .iter()
            .any(|domain| host == *domain || host.ends_with(&format!(".{domain}"))))
    }

    /// Retrieve the stored explicit source snapshot within token scope.
    pub fn get_source_snapshot(
        &self,
        org_id: &str,
        project_scope: Option<&str>,
        scan_id: &str,
    ) -> Result<Option<ApiSourceSnapshot>> {
        let conn = self.lock()?;
        let scope_filter = project_scope.unwrap_or_default();
        let scan_exists: Option<String> = conn
            .query_row(
                "SELECT project_id FROM scan_jobs
                 WHERE id = ?1 AND org_id = ?2 AND (?3 = '' OR project_id = ?3)",
                params![scan_id, org_id, scope_filter],
                |row| row.get(0),
            )
            .optional()
            .map_err(storage_err)?;
        if scan_exists.is_none() {
            return Ok(None);
        }
        let row: Option<(String, String)> = conn
            .query_row(
                "SELECT files_json, uploaded_at FROM agent_sources
                 WHERE org_id = ?1 AND scan_id = ?2 AND (?3 = '' OR project_id = ?3)",
                params![org_id, scan_id, scope_filter],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(storage_err)?;
        let Some((files_json, uploaded_at)) = row else {
            return Ok(None);
        };
        let files: Vec<ApiSourceFile> = serde_json::from_str(&files_json)?;
        Ok(Some(ApiSourceSnapshot {
            scan_id: scan_id.to_string(),
            files,
            uploaded_at,
        }))
    }

    /// Delete records older than the RFC 3339 `cutoff` timestamp.
    pub fn purge_older_than(&self, cutoff: &str) -> Result<RetentionReport> {
        if rss_core::clock::parse_rfc3339(cutoff).is_none() {
            return Err(RssError::InvalidInput(
                "retention cutoff must be an RFC 3339 timestamp".into(),
            ));
        }
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(storage_err)?;
        let old_scans = "SELECT id FROM scan_jobs WHERE created_at < ?1";
        let findings = tx
            .execute(
                &format!("DELETE FROM findings WHERE scan_id IN ({old_scans})"),
                params![cutoff],
            )
            .map_err(storage_err)?;
        let sources = tx
            .execute(
                &format!("DELETE FROM agent_sources WHERE scan_id IN ({old_scans})"),
                params![cutoff],
            )
            .map_err(storage_err)?;
        let scans = tx
            .execute(
                "DELETE FROM scan_jobs WHERE created_at < ?1",
                params![cutoff],
            )
            .map_err(storage_err)?;
        let orphan_findings = tx
            .execute(
                "DELETE FROM findings WHERE scan_id NOT IN (SELECT id FROM scan_jobs)",
                [],
            )
            .map_err(storage_err)?;
        let audit_events = tx
            .execute(
                "DELETE FROM audit_events WHERE timestamp < ?1",
                params![cutoff],
            )
            .map_err(storage_err)?;
        let sessions = tx
            .execute(
                "DELETE FROM user_sessions WHERE expires_at < ?1",
                params![unix_now()],
            )
            .map_err(storage_err)?;
        tx.commit().map_err(storage_err)?;
        Ok(RetentionReport {
            cutoff: cutoff.to_string(),
            scans_deleted: scans,
            findings_deleted: findings + orphan_findings,
            source_uploads_deleted: sources,
            audit_events_deleted: audit_events,
            sessions_deleted: sessions,
        })
    }

    /// Resolve the organization that owns a project (for access checks).
    pub fn project_org(&self, project_id: &str) -> Result<Option<String>> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT org_id FROM projects WHERE id = ?1",
            params![project_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(storage_err)
    }
}

fn validate_db_key(key_hex: &str) -> Result<String> {
    let trimmed = key_hex.trim();
    if trimmed.len() != 64 || !trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(RssError::Config(
            "database encryption key must be exactly 64 hexadecimal characters (32 bytes)".into(),
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn apply_db_key(conn: &Connection, hex_key: &str) -> Result<()> {
    // hex_key is validated as 64 hex characters, so this interpolation cannot
    // inject SQL. SQLCipher raw-key syntax is `x'<64 hex>'`.
    let pragma = format!("PRAGMA key = \"x'{hex_key}'\";");
    conn.execute_batch(&pragma).map_err(storage_err)?;
    // Force SQLCipher to read the schema/page 1 so a wrong key fails early.
    conn.query_row("SELECT count(*) FROM sqlite_master", [], |row| {
        row.get::<_, i64>(0)
    })
    .map_err(storage_err)?;
    Ok(())
}

type LoginRow = (
    String,
    String,
    Option<String>,
    String,
    Option<String>,
    String,
    i64,
);

type OidcUserRow = (
    String,
    String,
    String,
    Option<String>,
    i64,
    String,
    Option<String>,
);

fn normalize_email(email: &str) -> Result<String> {
    let normalized = email.trim().to_ascii_lowercase();
    if normalized.is_empty()
        || normalized.len() > 254
        || normalized
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(RssError::InvalidInput(
            "email must be a valid address of at most 254 characters".into(),
        ));
    }
    let mut parts = normalized.split('@');
    let local = parts.next().unwrap_or_default();
    let domain = parts.next().unwrap_or_default();
    if local.is_empty() || domain.is_empty() || parts.next().is_some() || !domain.contains('.') {
        return Err(RssError::InvalidInput(
            "email must be a valid address".into(),
        ));
    }
    Ok(normalized)
}

fn validate_password(password: &str) -> Result<()> {
    let chars = password.chars().count();
    if !(12..=256).contains(&chars) || password.chars().any(char::is_control) {
        return Err(RssError::InvalidInput(
            "password must be 12-256 printable characters".into(),
        ));
    }
    Ok(())
}

fn normalize_domain(domain: &str) -> Result<String> {
    let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty()
        || normalized.len() > 253
        || normalized
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
        || normalized.parse::<std::net::IpAddr>().is_ok()
    {
        return Err(RssError::InvalidInput(
            "domain must be a valid DNS domain name".into(),
        ));
    }
    let labels: Vec<&str> = normalized.split('.').collect();
    if labels.len() < 2
        || labels.iter().any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
    {
        return Err(RssError::InvalidInput(
            "domain must be a valid DNS domain name".into(),
        ));
    }
    Ok(normalized)
}

fn build_domain_challenge(
    domain: String,
    token: String,
    created_at: String,
    verified_at: Option<String>,
) -> ApiDomain {
    ApiDomain {
        challenge_name: format!("_rss-verification.{domain}"),
        txt_value: format!("rss-domain-verification={token}"),
        domain,
        verified: verified_at.is_some(),
        created_at,
        verified_at,
    }
}

fn map_user(row: &rusqlite::Row<'_>) -> rusqlite::Result<ApiUser> {
    let role_text: String = row.get(2)?;
    let role = Role::parse(&role_text).unwrap_or(Role::Member);
    let active: i64 = row.get(4)?;
    Ok(ApiUser {
        id: row.get(0)?,
        email: row.get(1)?,
        role,
        project_id: row.get(3)?,
        active: active != 0,
        created_at: row.get(5)?,
        disabled_at: row.get(6)?,
    })
}

fn query_user_with_conn(conn: &Connection, org_id: &str, user_id: &str) -> Result<Option<ApiUser>> {
    conn.query_row(
        "SELECT id, email, role, project_id, active, created_at, disabled_at
         FROM users WHERE id = ?1 AND org_id = ?2",
        params![user_id, org_id],
        map_user,
    )
    .optional()
    .map_err(storage_err)
}

/// Compute an RFC 3339 retention cutoff `days` in the past (1-3650 days).
pub fn retention_cutoff_rfc3339(days: u32) -> Result<String> {
    if !(1..=3650).contains(&days) {
        return Err(RssError::InvalidInput(
            "retention_days must be between 1 and 3650".into(),
        ));
    }
    let cutoff = time::OffsetDateTime::now_utc() - time::Duration::days(i64::from(days));
    Ok(rss_core::clock::format_rfc3339(cutoff))
}

fn generate_token(prefix: &str) -> String {
    format!(
        "rss_{prefix}_{}{}",
        Uuid::new_v4().simple(),
        Uuid::new_v4().simple()
    )
}

fn hash_token(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    hex::encode(digest)
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn validate_secret_token(token: &str) -> Result<()> {
    if token.len() < 16 || token.len() > 512 || token.chars().any(char::is_control) {
        return Err(RssError::Config(
            "bootstrap API token must be 16-512 printable characters".into(),
        ));
    }
    Ok(())
}

fn validate_source_path(path: &str) -> Result<()> {
    if path.is_empty()
        || path.len() > 512
        || path.chars().any(char::is_control)
        || path.starts_with('/')
        || path.contains('\\')
        || path.contains(':')
    {
        return Err(RssError::InvalidInput(
            "source path must be a safe relative path".into(),
        ));
    }
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(RssError::InvalidInput(
                "source path must be a safe relative path".into(),
            ));
        }
    }
    Ok(())
}

fn validate_scan_options(options: &ScanCreateOptions) -> Result<()> {
    if options.tags.len() > 32 {
        return Err(RssError::InvalidInput(
            "scan options may contain at most 32 tags".into(),
        ));
    }
    for tag in &options.tags {
        if tag.trim().is_empty() || tag.chars().count() > 64 || tag.chars().any(char::is_control) {
            return Err(RssError::InvalidInput(
                "scan tags must be 1-64 printable characters".into(),
            ));
        }
    }
    for engine in &options.engines {
        if !matches!(engine.as_str(), "secrets" | "sca" | "sast" | "dast") {
            return Err(RssError::InvalidInput(format!(
                "unknown engine '{engine}' in scan options"
            )));
        }
    }
    Ok(())
}

fn validate_scan_id(scan_id: &str) -> Result<()> {
    if scan_id.is_empty()
        || scan_id.len() > 128
        || !scan_id.starts_with("scan-")
        || !scan_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(RssError::InvalidInput(
            "scan_id must start with 'scan-' and use letters, digits, '-' or '_'".into(),
        ));
    }
    Ok(())
}

fn truncate_chars(value: &str, max: usize) -> String {
    value.chars().take(max).collect()
}

fn storage_err(error: rusqlite::Error) -> RssError {
    // The detailed SQLite message may contain query fragments; keep it out of
    // public messages (RssError::public_message hides Storage details).
    RssError::Storage(format!("database operation failed: {error}"))
}

fn map_project(row: &rusqlite::Row<'_>) -> rusqlite::Result<ApiProject> {
    Ok(ApiProject {
        id: row.get(0)?,
        name: row.get(1)?,
        description: row.get(2)?,
        created_at: row.get(3)?,
    })
}

fn map_agent(row: &rusqlite::Row<'_>) -> rusqlite::Result<ApiAgent> {
    let active: i64 = row.get(3)?;
    Ok(ApiAgent {
        id: row.get(0)?,
        project_id: row.get(1)?,
        name: row.get(2)?,
        active: active != 0,
        created_at: row.get(4)?,
        last_seen_at: row.get(5)?,
        revoked_at: row.get(6)?,
    })
}

fn map_scan(row: &rusqlite::Row<'_>) -> rusqlite::Result<ApiScanJob> {
    let status_text: String = row.get(4)?;
    let status: ScanStatus = status_text.parse().unwrap_or(ScanStatus::Failed);
    let summary_json: Option<String> = row.get(10)?;
    let summary = summary_json
        .as_deref()
        .and_then(|value| serde_json::from_str::<ScanSummary>(value).ok());
    let options_json: String = row.get(11)?;
    let options: ScanCreateOptions = serde_json::from_str(&options_json).unwrap_or_default();
    let findings_count: Option<i64> = row.get(8)?;
    Ok(ApiScanJob {
        id: row.get(0)?,
        project_id: row.get(1)?,
        kind: row.get(2)?,
        target: row.get(3)?,
        status,
        created_at: row.get(5)?,
        started_at: row.get(6)?,
        completed_at: row.get(7)?,
        findings_count: findings_count.map(|value| value.max(0) as usize),
        error: row.get(9)?,
        summary,
        tags: options.tags,
    })
}

fn query_scan_with_conn(
    conn: &Connection,
    org_id: &str,
    scan_id: &str,
) -> Result<Option<ApiScanJob>> {
    conn.query_row(
        "SELECT id, project_id, kind, target_display, status, created_at, started_at,
                completed_at, findings_count, error, summary_json, options_json
         FROM scan_jobs WHERE id = ?1 AND org_id = ?2",
        params![scan_id, org_id],
        map_scan,
    )
    .optional()
    .map_err(storage_err)
}

fn query_agent_with_conn(
    conn: &Connection,
    org_id: &str,
    agent_id: &str,
) -> Result<Option<ApiAgent>> {
    conn.query_row(
        "SELECT id, project_id, name, active, created_at, last_seen_at, revoked_at
         FROM agents WHERE id = ?1 AND org_id = ?2",
        params![agent_id, org_id],
        map_agent,
    )
    .optional()
    .map_err(storage_err)
}

fn replace_findings(
    tx: &rusqlite::Transaction<'_>,
    org_id: &str,
    project_id: &str,
    scan_id: &str,
    findings: &[Finding],
) -> Result<()> {
    tx.execute(
        "DELETE FROM findings WHERE org_id = ?1 AND scan_id = ?2",
        params![org_id, scan_id],
    )
    .map_err(storage_err)?;
    for finding in findings {
        let finding_json = serde_json::to_string(finding)?;
        let references_json = serde_json::to_string(&finding.references)?;
        tx.execute(
            "INSERT INTO findings
             (id, org_id, project_id, scan_id, rule_id, category, severity, confidence,
              status, title, description, evidence_summary, remediation, references_json,
              first_seen, last_seen, finding_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
            params![
                finding.id,
                org_id,
                project_id,
                scan_id,
                finding.rule_id,
                finding.category.as_str(),
                finding.severity.as_str(),
                finding.confidence.as_str(),
                finding.status.as_str(),
                finding.title,
                finding.description,
                finding.evidence.summary,
                finding.remediation,
                references_json,
                finding.first_seen,
                finding.last_seen,
                finding_json
            ],
        )
        .map_err(storage_err)?;
    }
    Ok(())
}

/// Convert a string severity for tests/tooling.
pub fn parse_severity(value: &str) -> Option<Severity> {
    value.parse().ok()
}

/// Convert a string category for tests/tooling.
pub fn parse_category(value: &str) -> Option<FindingCategory> {
    value.parse().ok()
}
