//! Bounded engine orchestration with lifecycle, cancellation and timeouts.

use std::collections::BTreeMap;
use std::sync::Arc;

use tokio::task::JoinSet;

use crate::cancel::CancellationToken;
use crate::clock::now_rfc3339;
use crate::config::Config;
use crate::context::{ScanContext, ScanRequest};
use crate::engine::{Engine, EngineOutput, ScanInput};
use crate::error::{Result, RssError};
use crate::model::{
    Diagnostic, DiagnosticLevel, EngineRunInfo, EngineStatus, ScanReport, ScanStatus, ScanSummary,
    ToolInfo,
};
use crate::repository::RepositorySnapshot;
use crate::version::SCHEMA_VERSION;

/// Orchestrates all analysis engines for a scan under shared resource limits.
pub struct ScanOrchestrator {
    engines: Vec<Arc<dyn Engine>>,
}

impl ScanOrchestrator {
    pub fn new(engines: Vec<Arc<dyn Engine>>) -> Self {
        Self { engines }
    }

    pub fn engines(&self) -> &[Arc<dyn Engine>] {
        &self.engines
    }

    /// Run a scan with a generated scan identifier.
    pub async fn run(
        &self,
        request: ScanRequest,
        config: Config,
        snapshot: Option<Arc<RepositorySnapshot>>,
        cancellation: CancellationToken,
    ) -> Result<ScanReport> {
        let scan_id = format!("scan-{}", uuid::Uuid::new_v4());
        self.run_with_scan_id(scan_id, request, config, snapshot, cancellation)
            .await
    }

    /// Run a scan with a caller-provided scan identifier (used by cloud jobs).
    pub async fn run_with_scan_id(
        &self,
        scan_id: String,
        request: ScanRequest,
        config: Config,
        snapshot: Option<Arc<RepositorySnapshot>>,
        cancellation: CancellationToken,
    ) -> Result<ScanReport> {
        config.validate()?;
        if request.target.is_repository() && snapshot.is_none() {
            return Err(RssError::InvalidInput(
                "repository snapshot is required for repository scans".into(),
            ));
        }
        let ctx = ScanContext::new(scan_id.clone(), &request, config, cancellation)?;
        let redactor = ctx.redactor();

        let mut engine_infos: Vec<EngineRunInfo> = self
            .engines
            .iter()
            .map(|engine| EngineRunInfo {
                engine: engine.name().to_string(),
                version: engine.version().to_string(),
                status: EngineStatus::Skipped,
                findings_count: 0,
                message: Some("not executed".to_string()),
            })
            .collect();
        let mut applicable_flags = vec![false; self.engines.len()];
        let mut applicable: Vec<(usize, Arc<dyn Engine>)> = Vec::new();

        for (index, engine) in self.engines.iter().enumerate() {
            let disabled = ctx
                .config
                .scan
                .disabled_engines
                .iter()
                .any(|name| name == engine.name());
            if disabled {
                engine_infos[index].message = Some("disabled by configuration".to_string());
                continue;
            }
            if !engine.applies_to(&request.target) {
                engine_infos[index].message =
                    Some("engine does not support this target type".to_string());
                continue;
            }
            applicable_flags[index] = true;
            applicable.push((index, engine.clone()));
        }

        if applicable.is_empty() {
            return Err(RssError::InvalidInput(
                "no applicable scan engines are enabled for this target".into(),
            ));
        }

        let input = ScanInput {
            repository: snapshot,
        };
        let concurrency = ctx.limits.max_concurrency.max(1);
        let mut join_set: JoinSet<(usize, Result<EngineOutput>)> = JoinSet::new();
        let mut engine_results: Vec<Option<Result<EngineOutput>>> =
            (0..self.engines.len()).map(|_| None).collect();
        let mut next = 0usize;
        let mut join_failures = 0usize;

        while next < applicable.len() || !join_set.is_empty() {
            let can_start = !ctx.cancellation.is_cancelled() && !ctx.deadline_exceeded();
            while can_start && next < applicable.len() && join_set.len() < concurrency {
                let (index, engine) = applicable[next].clone();
                let task_ctx = ctx.clone();
                let task_input = input.clone();
                join_set.spawn(async move {
                    let outcome = run_engine_limited(engine.as_ref(), &task_ctx, &task_input).await;
                    (index, outcome)
                });
                next += 1;
            }

            if join_set.is_empty() {
                break;
            }

            match join_set.join_next().await {
                Some(Ok((index, outcome))) => {
                    engine_results[index] = Some(outcome);
                }
                Some(Err(_join_error)) => {
                    // An engine panicked or its task was aborted. We cannot map
                    // JoinError back to an index, so the missing result is marked
                    // failed during aggregation below.
                    join_failures += 1;
                }
                None => break,
            }

            if ctx.cancellation.is_cancelled() || ctx.deadline_exceeded() {
                join_set.abort_all();
                while join_set.join_next().await.is_some() {}
                break;
            }
        }

        let mut findings = Vec::new();
        let mut diagnostics: Vec<Diagnostic> = Vec::new();
        let mut dependencies = Vec::new();
        let mut metadata: BTreeMap<String, String> = BTreeMap::new();
        let mut limitations = ScanReport::default_limitations();

        if let Some(snapshot) = &input.repository {
            for diagnostic in &snapshot.diagnostics {
                let mut diagnostic = diagnostic.clone();
                diagnostic.redact_in_place(&redactor);
                if !diagnostics.iter().any(|existing| {
                    existing.code == diagnostic.code
                        && existing.message == diagnostic.message
                        && existing.context == diagnostic.context
                }) {
                    diagnostics.push(diagnostic);
                }
            }
        }

        if join_failures > 0 {
            diagnostics.push(Diagnostic::error(
                "engine.task_failed",
                "an analysis engine task failed unexpectedly",
            ));
        }

        let mut any_completed = false;
        let mut any_failure = join_failures > 0;
        let mut any_cancelled = false;

        for index in 0..self.engines.len() {
            let Some(outcome) = engine_results[index].take() else {
                if applicable_flags[index] {
                    let (status, message) = if ctx.cancellation.is_cancelled() {
                        (
                            EngineStatus::Cancelled,
                            "scan cancelled before engine completed",
                        )
                    } else if ctx.deadline_exceeded() {
                        (
                            EngineStatus::TimedOut,
                            "scan timeout exceeded before engine completed",
                        )
                    } else {
                        (EngineStatus::Failed, "engine did not complete")
                    };
                    engine_infos[index].status = status;
                    engine_infos[index].message = Some(message.to_string());
                    match status {
                        EngineStatus::Cancelled => any_cancelled = true,
                        EngineStatus::TimedOut | EngineStatus::Failed => {
                            any_failure = true;
                            let code = if status == EngineStatus::TimedOut {
                                "engine.timeout"
                            } else {
                                "engine.failed"
                            };
                            diagnostics.push(
                                Diagnostic::error(code, message)
                                    .with_engine(engine_infos[index].engine.clone()),
                            );
                        }
                        EngineStatus::Completed | EngineStatus::Skipped => {}
                    }
                }
                continue;
            };

            match outcome {
                Ok(mut output) => {
                    for finding in &mut output.findings {
                        finding.ensure_timestamps(&ctx.started_at);
                        finding.redact_in_place(&redactor);
                    }
                    for diagnostic in &mut output.diagnostics {
                        diagnostic.redact_in_place(&redactor);
                    }
                    for dependency in &mut output.dependencies {
                        dependency.redact_in_place(&redactor);
                    }
                    for value in output.metadata.values_mut() {
                        *value = redactor.redact_text(value);
                    }
                    if let Some(engine_limitations) = output.metadata.remove("limitations") {
                        for line in engine_limitations.lines() {
                            let line = line.trim();
                            if !line.is_empty() {
                                limitations.push(redactor.redact_text(line));
                            }
                        }
                    }
                    let findings_count = output.findings.len();
                    engine_infos[index].status = EngineStatus::Completed;
                    engine_infos[index].findings_count = findings_count;
                    engine_infos[index].message = None;
                    findings.extend(output.findings);
                    diagnostics.extend(output.diagnostics);
                    dependencies.extend(output.dependencies);
                    for (key, value) in output.metadata {
                        metadata.entry(key).or_insert(value);
                    }
                    any_completed = true;
                }
                Err(RssError::Cancelled) => {
                    any_cancelled = true;
                    any_failure = true;
                    engine_infos[index].status = EngineStatus::Cancelled;
                    engine_infos[index].message = Some("scan cancelled".to_string());
                }
                Err(RssError::Timeout(_)) => {
                    any_failure = true;
                    engine_infos[index].status = EngineStatus::TimedOut;
                    engine_infos[index].message = Some("analysis engine timed out".to_string());
                    diagnostics.push(
                        Diagnostic::error("engine.timeout", "analysis engine timed out")
                            .with_engine(engine_infos[index].engine.clone()),
                    );
                }
                Err(error) => {
                    any_failure = true;
                    let message = redactor.redact_text(&error.public_message());
                    engine_infos[index].status = EngineStatus::Failed;
                    engine_infos[index].message = Some(message.clone());
                    diagnostics.push(
                        Diagnostic::error("engine.failed", message)
                            .with_engine(engine_infos[index].engine.clone()),
                    );
                }
            }
        }

        // Stable ordering, then remove duplicate finding IDs.
        crate::model::sort_and_deduplicate_findings(&mut findings);

        let status = if any_cancelled {
            ScanStatus::Cancelled
        } else if any_failure && !any_completed {
            ScanStatus::Failed
        } else if any_failure
            || diagnostics
                .iter()
                .any(|d| d.level == DiagnosticLevel::Error)
        {
            ScanStatus::CompletedWithErrors
        } else {
            ScanStatus::Completed
        };

        let mut summary = ScanSummary::from_findings(&findings);
        summary.engines_completed = engine_infos
            .iter()
            .filter(|info| info.status == EngineStatus::Completed)
            .count();
        summary.engines_with_errors = engine_infos
            .iter()
            .filter(|info| {
                matches!(
                    info.status,
                    EngineStatus::Failed | EngineStatus::TimedOut | EngineStatus::Cancelled
                )
            })
            .count();
        summary.engines_skipped = engine_infos
            .iter()
            .filter(|info| info.status == EngineStatus::Skipped)
            .count();

        let mut report = ScanReport {
            schema_version: SCHEMA_VERSION.to_string(),
            scan_id,
            tool: ToolInfo::default(),
            target: ctx.target.redacted(),
            status,
            started_at: ctx.started_at.clone(),
            completed_at: now_rfc3339(),
            duration_ms: ctx.elapsed_ms(),
            engines: engine_infos,
            summary,
            findings,
            diagnostics,
            dependencies,
            metadata,
            limitations,
        };
        report.redact_in_place(&redactor);
        Ok(report)
    }
}

async fn run_engine_limited(
    engine: &dyn Engine,
    ctx: &ScanContext,
    input: &ScanInput,
) -> Result<EngineOutput> {
    ctx.checkpoint()?;
    let analyze = engine.analyze(ctx, input);
    tokio::pin!(analyze);
    let deadline = tokio::time::Instant::from_std(ctx.deadline);
    tokio::select! {
        biased;
        _ = ctx.cancellation.cancelled() => Err(RssError::Cancelled),
        _ = tokio::time::sleep_until(deadline) => Err(RssError::Timeout("scan timeout exceeded".into())),
        result = &mut analyze => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::ScanTarget;
    use crate::model::{
        Confidence, Evidence, Finding, FindingCategory, Location, RuleMetadata, Severity,
    };
    use async_trait::async_trait;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    struct FakeEngine {
        name: &'static str,
        rule_id: &'static str,
        repo_only: bool,
        behavior: Behavior,
        called: Arc<AtomicBool>,
        active: Option<Arc<AtomicUsize>>,
        max_active: Option<Arc<AtomicUsize>>,
    }

    enum Behavior {
        Finding,
        Fail,
        Slow(Duration),
        WaitForCancel,
    }

    impl FakeEngine {
        fn new(name: &'static str, rule_id: &'static str) -> Self {
            Self {
                name,
                rule_id,
                repo_only: true,
                behavior: Behavior::Finding,
                called: Arc::new(AtomicBool::new(false)),
                active: None,
                max_active: None,
            }
        }

        fn with_behavior(mut self, behavior: Behavior) -> Self {
            self.behavior = behavior;
            self
        }

        fn with_concurrency_probe(
            mut self,
            active: Arc<AtomicUsize>,
            max_active: Arc<AtomicUsize>,
        ) -> Self {
            self.active = Some(active);
            self.max_active = Some(max_active);
            self
        }
    }

    #[async_trait]
    impl Engine for FakeEngine {
        fn name(&self) -> &'static str {
            self.name
        }

        fn version(&self) -> &'static str {
            "test-1.0"
        }

        fn rules(&self) -> Vec<RuleMetadata> {
            vec![self.rule_metadata()]
        }

        fn applies_to(&self, target: &ScanTarget) -> bool {
            if self.repo_only {
                target.is_repository()
            } else {
                target.is_url()
            }
        }

        async fn analyze(&self, ctx: &ScanContext, _input: &ScanInput) -> Result<EngineOutput> {
            self.called.store(true, Ordering::SeqCst);
            if let (Some(active), Some(max_active)) = (&self.active, &self.max_active) {
                let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                max_active.fetch_max(now, Ordering::SeqCst);
            }
            let result = match &self.behavior {
                Behavior::Finding => {
                    let rule = self.rule_metadata();
                    let finding = Finding::from_rule(
                        &rule,
                        Location::file("src/lib.rs", Some(7)),
                        Evidence::new("synthetic evidence"),
                        None,
                    );
                    Ok(EngineOutput::new().with_finding(finding))
                }
                Behavior::Fail => Err(RssError::Engine {
                    engine: self.name.to_string(),
                    message: "synthetic failure".into(),
                }),
                Behavior::Slow(duration) => {
                    tokio::time::sleep(*duration).await;
                    let rule = self.rule_metadata();
                    Ok(EngineOutput::new().with_finding(Finding::from_rule(
                        &rule,
                        Location::file("slow.rs", Some(1)),
                        Evidence::new("slow engine finding"),
                        None,
                    )))
                }
                Behavior::WaitForCancel => {
                    ctx.cancellation.cancelled().await;
                    Err(RssError::Cancelled)
                }
            };
            if let Some(active) = &self.active {
                active.fetch_sub(1, Ordering::SeqCst);
            }
            result
        }
    }

    impl FakeEngine {
        fn rule_metadata(&self) -> RuleMetadata {
            RuleMetadata::new(
                self.rule_id,
                format!("Rule {}", self.rule_id),
                FindingCategory::Sast,
                Severity::High,
                Confidence::High,
                "Synthetic rule description",
                "Synthetic remediation",
            )
            .with_engine(self.name)
        }
    }

    fn repo_snapshot() -> Arc<RepositorySnapshot> {
        Arc::new(RepositorySnapshot::new(std::path::PathBuf::from(
            "/tmp/fixture",
        )))
    }

    async fn run_simple(engines: Vec<Arc<dyn Engine>>) -> Result<ScanReport> {
        let orchestrator = ScanOrchestrator::new(engines);
        orchestrator
            .run_with_scan_id(
                "scan-test".into(),
                ScanRequest::repository("fixture"),
                Config::default(),
                Some(repo_snapshot()),
                CancellationToken::new(),
            )
            .await
    }

    #[tokio::test]
    async fn aggregates_findings_sorts_and_stamps_metadata() {
        let first = Arc::new(FakeEngine::new("alpha", "RSS-TEST-001"));
        let second = Arc::new(FakeEngine::new("beta", "RSS-TEST-002"));
        let report = run_simple(vec![first, second]).await.unwrap();
        assert_eq!(report.status, ScanStatus::Completed);
        assert_eq!(report.schema_version, SCHEMA_VERSION);
        assert_eq!(report.scan_id, "scan-test");
        assert_eq!(report.findings.len(), 2);
        assert_eq!(report.summary.total, 2);
        assert_eq!(report.summary.high, 2);
        assert_eq!(report.summary.engines_completed, 2);
        assert_eq!(report.engines.len(), 2);
        assert!(report.findings.iter().all(|f| !f.first_seen.is_empty()));
        assert_eq!(report.findings[0].first_seen, report.started_at);
        assert!(report.findings[0].id < report.findings[1].id);
        assert!(!report.limitations.is_empty());
        assert_eq!(report.target, ScanTarget::repository("fixture"));
    }

    #[tokio::test]
    async fn deterministic_runs_produce_same_finding_ids_and_order() {
        let run_once = || async {
            let engines: Vec<Arc<dyn Engine>> = vec![
                Arc::new(FakeEngine::new("alpha", "RSS-TEST-001")),
                Arc::new(FakeEngine::new("beta", "RSS-TEST-002")),
            ];
            run_simple(engines).await.unwrap()
        };
        let first = run_once().await;
        let second = run_once().await;
        let first_ids: Vec<&str> = first.findings.iter().map(|f| f.id.as_str()).collect();
        let second_ids: Vec<&str> = second.findings.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(first_ids, second_ids);
        assert_eq!(first.summary, second.summary);
    }

    #[tokio::test]
    async fn unauthorized_url_target_is_rejected_without_calling_engine() {
        let engine = Arc::new(FakeEngine {
            name: "dast",
            rule_id: "RSS-TEST-DAST",
            repo_only: false,
            behavior: Behavior::Finding,
            called: Arc::new(AtomicBool::new(false)),
            active: None,
            max_active: None,
        });
        let orchestrator = ScanOrchestrator::new(vec![engine.clone()]);
        let err = orchestrator
            .run(
                ScanRequest::url("https://example.com"),
                Config::default(),
                None,
                CancellationToken::new(),
            )
            .await
            .unwrap_err();
        assert_eq!(err.category(), crate::ErrorCategory::Forbidden);
        assert!(!engine.called.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn no_applicable_engines_is_an_input_error() {
        let engine = Arc::new(FakeEngine::new("repo", "RSS-TEST-001"));
        let orchestrator = ScanOrchestrator::new(vec![engine]);
        let err = orchestrator
            .run(
                ScanRequest::url("https://example.com").authorized(true),
                Config::default(),
                None,
                CancellationToken::new(),
            )
            .await
            .unwrap_err();
        assert_eq!(err.category(), crate::ErrorCategory::InvalidInput);
    }

    #[tokio::test]
    async fn repository_scan_requires_snapshot() {
        let engine = Arc::new(FakeEngine::new("repo", "RSS-TEST-001"));
        let orchestrator = ScanOrchestrator::new(vec![engine]);
        let err = orchestrator
            .run(
                ScanRequest::repository("fixture"),
                Config::default(),
                None,
                CancellationToken::new(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, RssError::InvalidInput(_)));
    }

    #[tokio::test]
    async fn disabled_engine_is_skipped() {
        let mut config = Config::default();
        config.scan.disabled_engines = vec!["secrets".into()];
        let orchestrator = ScanOrchestrator::new(vec![
            Arc::new(FakeEngine::new("secrets", "RSS-TEST-001")),
            Arc::new(FakeEngine::new("sca", "RSS-TEST-002")),
        ]);
        let report = orchestrator
            .run(
                ScanRequest::repository("fixture"),
                config,
                Some(repo_snapshot()),
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.summary.engines_skipped, 1);
        let skipped = report
            .engines
            .iter()
            .find(|e| e.engine == "secrets")
            .unwrap();
        assert_eq!(skipped.status, EngineStatus::Skipped);
    }

    #[tokio::test]
    async fn engine_failure_produces_completed_with_errors() {
        let failing =
            Arc::new(FakeEngine::new("broken", "RSS-TEST-003").with_behavior(Behavior::Fail));
        let ok = Arc::new(FakeEngine::new("good", "RSS-TEST-001"));
        let report = run_simple(vec![failing, ok]).await.unwrap();
        assert_eq!(report.status, ScanStatus::CompletedWithErrors);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.summary.engines_completed, 1);
        assert_eq!(report.summary.engines_with_errors, 1);
        assert!(report
            .diagnostics
            .iter()
            .any(|d| d.code == "engine.failed" && d.level == DiagnosticLevel::Error));
        let broken = report
            .engines
            .iter()
            .find(|e| e.engine == "broken")
            .unwrap();
        assert_eq!(broken.status, EngineStatus::Failed);
    }

    #[tokio::test]
    async fn all_engines_failing_marks_scan_failed() {
        let failing =
            Arc::new(FakeEngine::new("broken", "RSS-TEST-003").with_behavior(Behavior::Fail));
        let report = run_simple(vec![failing]).await.unwrap();
        assert_eq!(report.status, ScanStatus::Failed);
        assert!(report.findings.is_empty());
    }

    #[tokio::test]
    async fn cancellation_interrupts_running_engine_quickly() {
        let engine = Arc::new(
            FakeEngine::new("slow", "RSS-TEST-004").with_behavior(Behavior::WaitForCancel),
        );
        let orchestrator = ScanOrchestrator::new(vec![engine]);
        let token = CancellationToken::new();
        let cancel_clone = token.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            cancel_clone.cancel();
        });
        let started = Instant::now();
        let report = tokio::time::timeout(
            Duration::from_secs(2),
            orchestrator.run(
                ScanRequest::repository("fixture"),
                Config::default(),
                Some(repo_snapshot()),
                token,
            ),
        )
        .await
        .expect("run must finish after cancellation")
        .unwrap();
        assert_eq!(report.status, ScanStatus::Cancelled);
        assert_eq!(report.engines[0].status, EngineStatus::Cancelled);
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn cancellation_before_start_yields_cancelled_report() {
        let engine = Arc::new(FakeEngine::new("alpha", "RSS-TEST-001"));
        let called = engine.called.clone();
        let orchestrator = ScanOrchestrator::new(vec![engine]);
        let token = CancellationToken::new();
        token.cancel();
        let report = orchestrator
            .run(
                ScanRequest::repository("fixture"),
                Config::default(),
                Some(repo_snapshot()),
                token,
            )
            .await
            .unwrap();
        assert_eq!(report.status, ScanStatus::Cancelled);
        assert_eq!(report.engines[0].status, EngineStatus::Cancelled);
        assert!(!called.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn overall_timeout_marks_scan_failed_and_engine_timed_out() {
        let engine = Arc::new(
            FakeEngine::new("slow", "RSS-TEST-004")
                .with_behavior(Behavior::Slow(Duration::from_secs(5))),
        );
        let mut config = Config::default();
        config.scan.timeout_seconds = 1;
        let orchestrator = ScanOrchestrator::new(vec![engine]);
        let started = Instant::now();
        let report = orchestrator
            .run(
                ScanRequest::repository("fixture"),
                config,
                Some(repo_snapshot()),
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert!(started.elapsed() < Duration::from_secs(3));
        assert_eq!(report.status, ScanStatus::Failed);
        assert_eq!(report.engines[0].status, EngineStatus::TimedOut);
        assert!(report
            .diagnostics
            .iter()
            .any(|d| d.code == "engine.timeout"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn engine_concurrency_is_bounded() {
        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(AtomicUsize::new(0));
        let engines: Vec<Arc<dyn Engine>> = vec![
            Arc::new(
                FakeEngine::new("e1", "RSS-TEST-001")
                    .with_behavior(Behavior::Slow(Duration::from_millis(80)))
                    .with_concurrency_probe(active.clone(), max_active.clone()),
            ),
            Arc::new(
                FakeEngine::new("e2", "RSS-TEST-002")
                    .with_behavior(Behavior::Slow(Duration::from_millis(80)))
                    .with_concurrency_probe(active.clone(), max_active.clone()),
            ),
            Arc::new(
                FakeEngine::new("e3", "RSS-TEST-003")
                    .with_behavior(Behavior::Slow(Duration::from_millis(80)))
                    .with_concurrency_probe(active.clone(), max_active.clone()),
            ),
            Arc::new(
                FakeEngine::new("e4", "RSS-TEST-004")
                    .with_behavior(Behavior::Slow(Duration::from_millis(80)))
                    .with_concurrency_probe(active.clone(), max_active.clone()),
            ),
        ];
        let mut config = Config::default();
        config.scan.engine_concurrency = 2;
        let orchestrator = ScanOrchestrator::new(engines);
        let report = orchestrator
            .run(
                ScanRequest::repository("fixture"),
                config,
                Some(repo_snapshot()),
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(report.findings.len(), 4);
        assert_eq!(report.status, ScanStatus::Completed);
        assert!(max_active.load(Ordering::SeqCst) <= 2);
        assert!(max_active.load(Ordering::SeqCst) >= 1);
    }

    #[tokio::test]
    async fn snapshot_diagnostics_are_included_and_redacted() {
        let mut snapshot = RepositorySnapshot::new(std::path::PathBuf::from("/tmp/fixture"));
        snapshot.diagnostics.push(Diagnostic::warning(
            "discovery.test",
            "synthetic discovery warning with AKIAIOSFODNN7EXAMPLE",
        ));
        let engine = Arc::new(FakeEngine::new("alpha", "RSS-TEST-001"));
        let orchestrator = ScanOrchestrator::new(vec![engine]);
        let report = orchestrator
            .run(
                ScanRequest::repository("fixture"),
                Config::default(),
                Some(Arc::new(snapshot)),
                CancellationToken::new(),
            )
            .await
            .unwrap();
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(json.contains("[REDACTED:aws_access_key:"));
        assert!(report
            .diagnostics
            .iter()
            .any(|d| d.code == "discovery.test"));
    }
}
