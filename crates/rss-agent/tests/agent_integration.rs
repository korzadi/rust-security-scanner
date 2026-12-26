//! End-to-end tests for the local RSS agent against an in-process API server.

use rss_agent::{AgentConfig, JobOutcome, LocalAgent};
use rss_api::model::ApiSourceFile;
use rss_api::{ApiClient, ApiConfig, AppState, Store};
use rss_core::config::Config;
use rss_core::context::ScanTarget;
use rss_core::error::RssError;
use rss_core::model::ScanStatus;
use serde_json::json;

const ADMIN_TOKEN: &str = "agent-integration-admin-token-123456";

struct TestApi {
    base_url: String,
    admin: ApiClient,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for TestApi {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn start_api() -> TestApi {
    let store = Store::open_in_memory().unwrap();
    store.bootstrap_admin(ADMIN_TOKEN).unwrap();
    let state = AppState::new(
        store,
        ApiConfig {
            require_verified_domains: false,
            ..ApiConfig::default()
        },
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let _ = rss_api::serve(listener, state).await;
    });
    let base_url = format!("http://{addr}");
    let admin = ApiClient::new(&base_url, ADMIN_TOKEN).unwrap();
    TestApi {
        base_url,
        admin,
        task,
    }
}

async fn spawn_lab() -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let response =
        "HTTP/1.1 200 OK\r\nConnection: close\r\nServer: lab/1.0\r\nContent-Length: 2\r\n\r\nok";
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let mut buffer = vec![0u8; 4096];
            let _ = socket.read(&mut buffer).await;
            let _ = socket.write_all(response.as_bytes()).await;
            let _ = socket.shutdown().await;
        }
    });
    port
}

fn agent_config_for_port(port: u16) -> AgentConfig {
    let mut scan_config = Config::default();
    scan_config.dast.allow_private_targets = true;
    scan_config.dast.allowed_ports = vec![80, 443, port];
    scan_config.sca.offline = true;
    AgentConfig {
        poll_interval_seconds: 1,
        scan_config,
        allow_source_upload: false,
    }
}

#[tokio::test]
async fn agent_enrolls_claims_scans_reports_and_honors_revocation() {
    let api = start_api().await;
    let project = api
        .admin
        .create_project("Agent Project", None)
        .await
        .unwrap();
    let lab_port = spawn_lab().await;

    let (enrollment, client) =
        LocalAgent::enroll(&api.base_url, ADMIN_TOKEN, &project.id, "local-agent")
            .await
            .unwrap();
    assert!(enrollment.token.starts_with("rss_agt_"));
    let agent = LocalAgent::new(client, agent_config_for_port(lab_port)).unwrap();

    let heartbeat = agent.heartbeat().await.unwrap();
    assert_eq!(heartbeat.agent_id, enrollment.agent_id);
    assert_eq!(heartbeat.project_id, project.id);
    assert_eq!(
        agent.agent_id().as_deref(),
        Some(enrollment.agent_id.as_str())
    );
    assert_eq!(agent.project_id().as_deref(), Some(project.id.as_str()));
    assert!(agent.last_heartbeat().is_some());

    let target = format!("http://127.0.0.1:{lab_port}/");
    let queued = api
        .admin
        .create_scan(
            &project.id,
            &target,
            rss_api::model::ScanCreateOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(queued.status, ScanStatus::Queued);

    let outcome = agent.process_next_job().await.unwrap();
    let JobOutcome::Completed(completed) = outcome else {
        panic!("expected completed job, got {outcome:?}");
    };
    assert_eq!(completed.id, queued.id);
    assert_eq!(completed.status, ScanStatus::Completed);
    assert!(completed.findings_count.unwrap_or(0) > 0);

    let report = api.admin.get_scan_report_json(&queued.id).await.unwrap();
    assert_eq!(report.scan_id, queued.id);
    assert!(!report.findings.is_empty());
    for finding in &report.findings {
        assert!(
            finding.evidence.snippets.is_empty(),
            "cloud reports must not include evidence snippets"
        );
    }

    let findings = api
        .admin
        .list_scan_findings(&queued.id, None, None)
        .await
        .unwrap();
    assert!(!findings.items.is_empty());

    assert!(matches!(
        agent.process_next_job().await.unwrap(),
        JobOutcome::Idle
    ));

    // Owner revokes the agent; no further API calls are authorized.
    let revoked = api.admin.revoke_agent(&enrollment.agent_id).await.unwrap();
    assert!(!revoked.active);
    let error = agent.heartbeat().await.unwrap_err();
    assert!(matches!(error, RssError::Unauthorized(_)), "{error:?}");
}

#[tokio::test]
async fn agent_reports_scan_failures_and_can_self_revoke() {
    let api = start_api().await;
    let project = api
        .admin
        .create_project("Failure Project", None)
        .await
        .unwrap();

    let (enrollment, client) =
        LocalAgent::enroll(&api.base_url, ADMIN_TOKEN, &project.id, "failing-agent")
            .await
            .unwrap();
    let lab_port = spawn_lab().await;
    let mut config = agent_config_for_port(lab_port);
    // With DAST disabled there is no applicable engine for URL targets, which
    // exercises the agent's failure-reporting path.
    config.scan_config.scan.disabled_engines = vec!["dast".into()];
    let agent = LocalAgent::new(client, config).unwrap();

    let target = format!("http://127.0.0.1:{lab_port}/");
    let queued = api
        .admin
        .create_scan(
            &project.id,
            &target,
            rss_api::model::ScanCreateOptions::default(),
        )
        .await
        .unwrap();
    let outcome = agent.process_next_job().await.unwrap();
    let JobOutcome::Failed { scan_id, error } = outcome else {
        panic!("expected failed job, got {outcome:?}");
    };
    assert_eq!(scan_id, queued.id);
    assert!(!error.is_empty());
    let scan = api.admin.get_scan(&queued.id).await.unwrap();
    assert_eq!(scan.status, ScanStatus::Failed);
    assert!(scan.error.is_some());

    agent.revoke().await.unwrap();
    let error = agent.heartbeat().await.unwrap_err();
    assert!(matches!(error, RssError::Unauthorized(_)), "{error:?}");
    let _ = enrollment;
}

#[tokio::test]
async fn agent_local_scan_works_without_cloud_and_repository_import_is_opt_in() {
    let repo = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(repo.path().join("src")).unwrap();
    std::fs::write(
        repo.path().join("src").join("main.rs"),
        "fn main() { println!(\"hello\"); }\n",
    )
    .unwrap();

    // Local scans never require a reachable API server.
    let offline = LocalAgent::with_token(
        "http://127.0.0.1:9",
        "offline-agent-token-0123456789",
        AgentConfig::default(),
    )
    .unwrap();
    let report = offline.scan_repository(repo.path()).await.unwrap();
    assert_eq!(report.status, ScanStatus::Completed);
    assert!(matches!(report.target, ScanTarget::Repository { .. }));

    let api = start_api().await;
    let project = api
        .admin
        .create_project("Repo Project", None)
        .await
        .unwrap();
    let (_enrollment, client) =
        LocalAgent::enroll(&api.base_url, ADMIN_TOKEN, &project.id, "repo-agent")
            .await
            .unwrap();
    let agent = LocalAgent::new(client, AgentConfig::default()).unwrap();

    // Importing a repository scan uploads redacted findings only.
    let imported = agent.import_repository(repo.path()).await.unwrap();
    assert_eq!(imported.kind, "repository");
    let stored = api.admin.get_scan_report_json(&imported.id).await.unwrap();
    assert!(stored
        .findings
        .iter()
        .all(|f| f.evidence.snippets.is_empty()));

    // No source was uploaded during import: a separate explicit upload succeeds.
    let source = vec![ApiSourceFile {
        path: "src/main.rs".into(),
        content: "fn main() {}\n".into(),
    }];
    let upload = agent
        .client()
        .agent_upload_source(&imported.id, source.clone(), true)
        .await
        .unwrap();
    assert_eq!(upload.files_count, 1);

    // Explicit opt-in is refused when the agent configuration disables it.
    let error = agent
        .import_repository_with_options(repo.path(), true)
        .await
        .unwrap_err();
    assert!(matches!(error, RssError::Forbidden(_)), "{error:?}");

    // With both agent opt-in and call opt-in, source is uploaded by the import.
    let upstream = api
        .admin
        .create_token(&rss_api::model::CreateTokenRequest {
            project_id: Some(project.id.clone()),
            role: rss_api::model::Role::Owner,
            expires_at: None,
        })
        .await
        .unwrap();
    assert!(upstream.token.starts_with("rss_pat_"));
    let (_, client2) = LocalAgent::enroll(
        &api.base_url,
        // A project-scoped owner token can enroll agents in its own project.
        &upstream.token,
        &project.id,
        "source-agent",
    )
    .await
    .unwrap();
    let opted_agent =
        LocalAgent::new(client2, AgentConfig::default().with_source_upload(true)).unwrap();
    let imported2 = opted_agent
        .import_repository_with_options(repo.path(), true)
        .await
        .unwrap();
    let second_upload = opted_agent
        .client()
        .agent_upload_source(&imported2.id, source, true)
        .await
        .unwrap_err();
    assert!(
        matches!(second_upload, RssError::Conflict(_)),
        "{second_upload:?}"
    );
}

#[tokio::test]
async fn agent_rejects_invalid_configuration_and_source_upload_without_opt_in() {
    let config = AgentConfig {
        poll_interval_seconds: 0,
        ..Default::default()
    };
    assert!(config.validate().is_err());

    let repo = tempfile::tempdir().unwrap();
    std::fs::write(repo.path().join("file.txt"), "hello\n").unwrap();
    let api = start_api().await;
    let project = api.admin.create_project("P", None).await.unwrap();
    let (_enrollment, client) = LocalAgent::enroll(&api.base_url, ADMIN_TOKEN, &project.id, "a")
        .await
        .unwrap();
    let agent = LocalAgent::new(client, AgentConfig::default()).unwrap();
    let error = agent
        .import_repository_with_options(repo.path(), true)
        .await
        .unwrap_err();
    assert!(matches!(error, RssError::Forbidden(_)));

    // Debug output never leaks bearer tokens.
    let debug = format!("{:?}", agent.client());
    assert!(!debug.contains("rss_agt_"));
    let json = json!({ "redacted": true });
    assert_eq!(json["redacted"], true);
}
