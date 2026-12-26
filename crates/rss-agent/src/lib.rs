//! Local agent for Rust Security Scanner (RSS).
//!
//! The agent enrolls with narrowly project-scoped credentials, polls for
//! authorized passive URL scan jobs, executes them locally with the same
//! versioned core engines as the CLI, and uploads only redacted findings and
//! metadata. It can also run local repository scans and import their redacted
//! reports. Source upload is off by default and requires a separate explicit
//! opt-in.
//!
//! All API communication goes through [`rss_api::ApiClient`]; the agent never
//! exposes raw secrets or unredacted evidence in uploaded reports.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rss_api::model::{sanitize_report_for_cloud, AgentEnrollment, ApiScanJob, ApiSourceFile};
use rss_api::ApiClient;
use rss_core::cancel::CancellationToken;
use rss_core::config::Config;
use rss_core::context::ScanRequest;
use rss_core::discovery::discover_repository_with_cancellation;
use rss_core::engine::Engine;
use rss_core::error::{Result, RssError};
use rss_core::model::ScanReport;
use rss_core::orchestrator::ScanOrchestrator;
use rss_core::Redactor;
use rss_dast::DastEngine;
use rss_sast::SastEngine;
use rss_sca::ScaEngine;
use rss_secrets::SecretsEngine;

/// Maximum serialized source upload accepted by the local agent.
pub const MAX_SOURCE_UPLOAD_FILES: usize = 500;
/// Maximum total characters of source content uploaded in one explicit opt-in.
pub const MAX_SOURCE_UPLOAD_CHARS: usize = 1_500_000;

/// Agent configuration.
#[derive(Debug, Clone)]
pub struct AgentConfig {
    /// Delay between empty queue polls in continuous mode (1-300 seconds).
    pub poll_interval_seconds: u64,
    /// Core scan configuration used for local execution.
    pub scan_config: Config,
    /// Whether the operator explicitly enabled source upload for local
    /// repository imports. Disabled by default; uploads additionally require
    /// a separate opt-in call.
    pub allow_source_upload: bool,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            poll_interval_seconds: 5,
            scan_config: Config::default(),
            allow_source_upload: false,
        }
    }
}

impl AgentConfig {
    /// Validate agent and embedded scan configuration.
    pub fn validate(&self) -> Result<()> {
        if self.poll_interval_seconds == 0 || self.poll_interval_seconds > 300 {
            return Err(RssError::Config(
                "agent poll_interval_seconds must be between 1 and 300".into(),
            ));
        }
        self.scan_config.validate()
    }

    /// Enable explicit source upload capability in this configuration.
    pub fn with_source_upload(mut self, enabled: bool) -> Self {
        self.allow_source_upload = enabled;
        self
    }
}

/// Agent lifecycle status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentStatus {
    /// Agent is ready and waiting for work.
    Ready,
    /// Agent is currently executing a scan.
    Scanning,
    /// Agent was revoked or stopped.
    Stopped,
}

#[derive(Debug, Clone)]
struct AgentRuntime {
    agent_id: Option<String>,
    project_id: Option<String>,
    status: AgentStatus,
    last_heartbeat: Option<String>,
    last_error: Option<String>,
}

/// Result of processing one poll cycle.
#[derive(Debug, Clone)]
pub enum JobOutcome {
    /// No queued job was available.
    Idle,
    /// A claimed URL scan completed and its report was accepted.
    Completed(Box<ApiScanJob>),
    /// A claimed URL scan failed and the failure was reported to the API.
    Failed { scan_id: String, error: String },
}

impl JobOutcome {
    /// Whether a job was claimed during this cycle.
    pub fn processed_job(&self) -> bool {
        !matches!(self, Self::Idle)
    }
}

/// Local RSS agent backed by the cloud API.
#[derive(Debug)]
pub struct LocalAgent {
    client: ApiClient,
    config: AgentConfig,
    runtime: Arc<Mutex<AgentRuntime>>,
}

impl LocalAgent {
    /// Create an agent from an authenticated API client and configuration.
    pub fn new(client: ApiClient, config: AgentConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            client,
            runtime: Arc::new(Mutex::new(AgentRuntime {
                agent_id: None,
                project_id: None,
                status: AgentStatus::Ready,
                last_heartbeat: None,
                last_error: None,
            })),
            config,
        })
    }

    /// Build an agent from an API URL and a scoped agent bearer token.
    pub fn with_token(base_url: &str, token: &str, config: AgentConfig) -> Result<Self> {
        let client = ApiClient::new(base_url, token)?;
        Self::new(client, config)
    }

    /// Enroll a new agent using an owner API token.
    ///
    /// Returns the one-time enrollment payload (including the agent token) and
    /// a ready-to-use agent client authenticated with that token.
    pub async fn enroll(
        base_url: &str,
        owner_token: &str,
        project_id: &str,
        name: &str,
    ) -> Result<(AgentEnrollment, ApiClient)> {
        let admin = ApiClient::new(base_url, owner_token)?;
        let enrollment = admin.enroll_agent(project_id, name).await?;
        let client = ApiClient::new(base_url, enrollment.token.clone())?;
        Ok((enrollment, client))
    }

    /// Access the underlying API client.
    pub fn client(&self) -> &ApiClient {
        &self.client
    }

    /// Current agent status.
    pub fn status(&self) -> AgentStatus {
        self.runtime
            .lock()
            .map(|runtime| runtime.status)
            .unwrap_or(AgentStatus::Stopped)
    }

    /// Last known agent identifier (populated by heartbeat).
    pub fn agent_id(&self) -> Option<String> {
        self.runtime
            .lock()
            .ok()
            .and_then(|runtime| runtime.agent_id.clone())
    }

    /// Last known project identifier (populated by heartbeat).
    pub fn project_id(&self) -> Option<String> {
        self.runtime
            .lock()
            .ok()
            .and_then(|runtime| runtime.project_id.clone())
    }

    /// Last heartbeat server timestamp.
    pub fn last_heartbeat(&self) -> Option<String> {
        self.runtime
            .lock()
            .ok()
            .and_then(|runtime| runtime.last_heartbeat.clone())
    }

    /// Last error message recorded locally (redacted).
    pub fn last_error(&self) -> Option<String> {
        self.runtime
            .lock()
            .ok()
            .and_then(|runtime| runtime.last_error.clone())
    }

    fn set_scanning(&self, scanning: bool) {
        if let Ok(mut runtime) = self.runtime.lock() {
            if runtime.status != AgentStatus::Stopped {
                runtime.status = if scanning {
                    AgentStatus::Scanning
                } else {
                    AgentStatus::Ready
                };
            }
        }
    }

    fn record_error(&self, error: Option<String>) {
        if let Ok(mut runtime) = self.runtime.lock() {
            runtime.last_error = error;
        }
    }

    /// Send a heartbeat, verifying that the agent token is active and scoped.
    pub async fn heartbeat(&self) -> Result<rss_api::AgentHeartbeat> {
        let heartbeat = self.client.agent_heartbeat().await?;
        if let Ok(mut runtime) = self.runtime.lock() {
            runtime.agent_id = Some(heartbeat.agent_id.clone());
            runtime.project_id = Some(heartbeat.project_id.clone());
            runtime.last_heartbeat = Some(heartbeat.server_time.clone());
            runtime.status = AgentStatus::Ready;
            runtime.last_error = None;
        }
        Ok(heartbeat)
    }

    /// Revoke this agent's credentials and stop the local runtime.
    pub async fn revoke(&self) -> Result<()> {
        self.client.agent_revoke_self().await?;
        if let Ok(mut runtime) = self.runtime.lock() {
            runtime.status = AgentStatus::Stopped;
        }
        Ok(())
    }

    /// Poll the API once, execute a claimed URL scan if present, and submit
    /// either the redacted report or a failure.
    pub async fn process_next_job(&self) -> Result<JobOutcome> {
        self.process_next_job_with_cancellation(CancellationToken::new())
            .await
    }

    /// Like [`Self::process_next_job`] with cooperative cancellation for the
    /// active scan.
    pub async fn process_next_job_with_cancellation(
        &self,
        cancellation: CancellationToken,
    ) -> Result<JobOutcome> {
        let Some(job) = self.client.agent_claim().await? else {
            self.set_scanning(false);
            return Ok(JobOutcome::Idle);
        };
        self.set_scanning(true);
        let scan_id = job.scan.id.clone();
        let request = ScanRequest::url(job.target_url).authorized(true);
        let orchestrator = url_orchestrator();
        let result = orchestrator
            .run_with_scan_id(
                scan_id.clone(),
                request,
                self.config.scan_config.clone(),
                None,
                cancellation,
            )
            .await;
        match result {
            Ok(mut report) => {
                let redactor = Redactor::new();
                report.redact_in_place(&redactor);
                sanitize_report_for_cloud(&mut report);
                match self.client.agent_submit_report(&scan_id, &report).await {
                    Ok(updated) => {
                        self.set_scanning(false);
                        self.record_error(None);
                        Ok(JobOutcome::Completed(Box::new(updated)))
                    }
                    Err(error) => {
                        self.set_scanning(false);
                        let safe = Redactor::new().redact_text(&error.public_message());
                        self.record_error(Some(safe));
                        Err(error)
                    }
                }
            }
            Err(error) => {
                let safe: String = Redactor::new()
                    .redact_text(&error.public_message())
                    .chars()
                    .take(500)
                    .collect();
                let fail_result = self.client.agent_fail_scan(&scan_id, &safe).await;
                self.set_scanning(false);
                self.record_error(Some(safe.clone()));
                match fail_result {
                    Ok(_) => Ok(JobOutcome::Failed {
                        scan_id,
                        error: safe,
                    }),
                    Err(report_error) => Err(report_error),
                }
            }
        }
    }

    /// Heartbeat and process at most one job.
    pub async fn run_once(&self) -> Result<JobOutcome> {
        self.heartbeat().await?;
        self.process_next_job().await
    }

    /// Run the agent loop until cancelled or `max_jobs` scans have been
    /// processed. With `max_jobs = None` the agent polls continuously.
    pub async fn run(
        &self,
        cancellation: CancellationToken,
        max_jobs: Option<usize>,
    ) -> Result<()> {
        let mut processed = 0usize;
        loop {
            if cancellation.is_cancelled() {
                return Err(RssError::Cancelled);
            }
            self.heartbeat().await?;
            let outcome = self
                .process_next_job_with_cancellation(cancellation.clone())
                .await?;
            if outcome.processed_job() {
                processed += 1;
                if max_jobs.is_some_and(|limit| processed >= limit) {
                    return Ok(());
                }
            } else if max_jobs.is_some() {
                return Ok(());
            } else {
                tokio::select! {
                    _ = cancellation.cancelled() => return Ok(()),
                    _ = tokio::time::sleep(Duration::from_secs(self.config.poll_interval_seconds)) => {}
                }
            }
        }
    }

    /// Run a local repository scan without contacting the API.
    pub async fn scan_repository(&self, path: &Path) -> Result<ScanReport> {
        self.scan_repository_with_cancellation(path, CancellationToken::new())
            .await
    }

    /// Run a local repository scan with cooperative cancellation.
    pub async fn scan_repository_with_cancellation(
        &self,
        path: &Path,
        cancellation: CancellationToken,
    ) -> Result<ScanReport> {
        self.config.validate()?;
        let snapshot = discover_repository_with_cancellation(
            path,
            &self.config.scan_config,
            cancellation.clone(),
        )?;
        let orchestrator = repository_orchestrator();
        let request = ScanRequest::repository(path.display().to_string());
        let mut report = orchestrator
            .run(
                request,
                self.config.scan_config.clone(),
                Some(Arc::new(snapshot)),
                cancellation,
            )
            .await?;
        report.redact_in_place(&Redactor::new());
        Ok(report)
    }

    /// Run a local repository scan and import its redacted report (metadata and
    /// findings only; evidence snippets are stripped before upload).
    pub async fn import_repository(&self, path: &Path) -> Result<ApiScanJob> {
        self.import_repository_with_options(path, false).await
    }

    /// Run a local repository scan, upload the redacted report, and only if
    /// `explicit_source_opt_in` is true AND the agent config enables source
    /// upload, upload the bounded source snapshot through the separate source
    /// endpoint.
    pub async fn import_repository_with_options(
        &self,
        path: &Path,
        explicit_source_opt_in: bool,
    ) -> Result<ApiScanJob> {
        self.config.validate()?;
        if explicit_source_opt_in && !self.config.allow_source_upload {
            return Err(RssError::Forbidden(
                "source upload is disabled in the agent configuration".into(),
            ));
        }
        let snapshot = discover_repository_with_cancellation(
            path,
            &self.config.scan_config,
            CancellationToken::new(),
        )?;
        let orchestrator = repository_orchestrator();
        let request = ScanRequest::repository(path.display().to_string());
        let mut report = orchestrator
            .run(
                request,
                self.config.scan_config.clone(),
                Some(Arc::new(snapshot.clone())),
                CancellationToken::new(),
            )
            .await?;
        report.redact_in_place(&Redactor::new());
        sanitize_report_for_cloud(&mut report);
        let job = self.client.agent_import_report(&report).await?;
        if explicit_source_opt_in {
            let mut files = Vec::new();
            let mut total_chars = 0usize;
            for file in &snapshot.files {
                if files.len() >= MAX_SOURCE_UPLOAD_FILES {
                    break;
                }
                let chars = file.content.chars().count();
                if total_chars + chars > MAX_SOURCE_UPLOAD_CHARS {
                    break;
                }
                total_chars += chars;
                files.push(ApiSourceFile {
                    path: file.relative_path.clone(),
                    content: file.content.clone(),
                });
            }
            self.client
                .agent_upload_source(&report.scan_id, files, true)
                .await?;
        }
        Ok(job)
    }
}

fn url_orchestrator() -> ScanOrchestrator {
    let engines: Vec<Arc<dyn Engine>> = vec![
        Arc::new(SecretsEngine::new()),
        Arc::new(ScaEngine::new()),
        Arc::new(SastEngine::new()),
        Arc::new(DastEngine::new()),
    ];
    ScanOrchestrator::new(engines)
}

fn repository_orchestrator() -> ScanOrchestrator {
    let engines: Vec<Arc<dyn Engine>> = vec![
        Arc::new(SecretsEngine::new()),
        Arc::new(ScaEngine::new()),
        Arc::new(SastEngine::new()),
    ];
    ScanOrchestrator::new(engines)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_agent_config_is_valid_and_source_upload_is_disabled() {
        let config = AgentConfig::default();
        config.validate().unwrap();
        assert!(!config.allow_source_upload);
        assert_eq!(config.poll_interval_seconds, 5);
    }

    #[test]
    fn invalid_poll_interval_is_rejected() {
        let mut config = AgentConfig {
            poll_interval_seconds: 0,
            ..Default::default()
        };
        assert!(config.validate().is_err());
        config.poll_interval_seconds = 301;
        assert!(config.validate().is_err());
    }

    #[test]
    fn client_debug_does_not_expose_token() {
        let client = ApiClient::new("http://127.0.0.1:8080", "agent-secret-token").unwrap();
        let text = format!("{client:?}");
        assert!(!text.contains("agent-secret-token"));
        assert!(text.contains("<redacted>"));
    }
}
