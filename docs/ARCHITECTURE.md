# System Architecture

## 1. Architectural goals

RSS uses a modular Rust core shared by the CLI, local agent, and cloud service. The design avoids separate implementations of scanning logic for local and hosted execution.

The architecture prioritizes:
- A small and testable core.
- Explicit boundaries between untrusted inputs and privileged operations.
- Independent scanner engines.
- Local operation without cloud services.
- Versioned contracts between components.
- Controlled concurrency and resource consumption.

## 2. Logical components

### User interfaces
- CLI: local scans, configuration, diagnostics, and report export.
- Web interface: cloud projects, scan history, findings, and organization settings.
- CI integration: CLI exit codes and SARIF output.

### Application services
- Scan orchestrator: validates requests, schedules engines, applies limits, and aggregates results.
- Policy service: applies severity thresholds, exclusions, and organization policies.
- Identity and authorization: authenticates users and enforces resource ownership.
- Reporting service: validates and renders normalized findings.

### Analysis engines
- SAST: deterministic source and configuration rules.
- SCA: manifests, lockfiles, dependency inventory, and advisory matching.
- Secret detection: credential patterns and high-confidence heuristics.
- DAST passive: bounded HTTP/TLS/header/cookie observations.

### Execution adapters
- Local CLI runner.
- Local agent.
- Cloud worker.
- CI runner.

All adapters invoke the same versioned core contracts.

## 3. Current workspace

Modules are created when their career begins; there are no empty placeholder crates.

```text
rust-security-scanner/
├── Cargo.toml
├── Cargo.lock
├── crates/
│   ├── rss-core/       # contracts, config, discovery, orchestration, redaction
│   ├── rss-cli/        # `rss` binary (local, API server, agent, MCP, AI commands)
│   ├── rss-secrets/    # secret detection engine
│   ├── rss-sca/        # dependency inventory and OSV advisory matching
│   ├── rss-sast/       # Rust/JS-TS/Python rules
│   ├── rss-dast/       # passive authorized URL checks and network safety policy
│   ├── rss-report/     # filters, policy, JSON/SARIF/HTML exporters
│   ├── rss-ai/         # Cyber Core-only MCP client
│   ├── rss-api/        # Axum HTTP API, SQLite store, client, static dashboard
│   ├── rss-agent/      # project-scoped local agent
│   └── rss-mcp/        # stdio JSON-RPC 2.0 MCP server
├── docs/
├── tests/
└── .github/
    └── workflows/
```

## 4. Technology choices

Implemented choices (dependencies reviewed via the locked workspace graph):
- Rust stable and Cargo workspaces.
- `clap` for CLI parsing.
- `tokio` for asynchronous execution.
- `axum` for HTTP APIs.
- `serde` / `serde_json` / `toml` for serialization and configuration.
- `reqwest` with rustls for outbound HTTP clients (redirects disabled for AI/API clients).
- `rusqlite` (bundled SQLite) for current single-node cloud persistence;
  PostgreSQL is not implemented.
- `sha2` for token hashing/fingerprints; base64 cursors are validated.
- JSON as the canonical interchange format.
- SARIF 2.1.0 for compatible static-analysis reporting.
- Self-contained HTML reports generated from validated internal models.

Do not add a crate merely because it is popular. Review maintenance, license,
security advisories, transitive dependencies, and whether the capability is
actually needed.

## 5. Data flow

### Local repository scan
1. CLI validates the requested path and options.
2. Core creates a scan context with time, file-count, size, and depth limits.
3. Discovery identifies supported manifests and source files.
4. Engines run under bounded concurrency.
5. Findings are normalized and redacted.
6. Policy evaluation computes the final status.
7. Report exporters write requested output.
8. Exit code reflects the documented CI policy.

### Local web/API scan
1. User supplies an explicit target.
2. Target validation resolves and classifies addresses.
3. Network policy rejects prohibited destinations.
4. HTTP client enforces timeouts, redirect limits, response-size limits, and per-host concurrency.
5. Passive checks collect observations.
6. Results are normalized and reported.

### Cloud scan
1. Authenticated client creates a job in an authorized project.
2. API validates organization membership, quotas, and scan scope.
3. Agent or worker receives a narrowly scoped job.
4. Execution occurs in an isolated environment.
5. Findings are redacted and normalized.
6. Tenant-scoped storage persists results.
7. Authorized users retrieve reports.

Cloud execution must not accept arbitrary commands or act as an unrestricted network proxy.

## 6. API contract (initial)

- `POST /v1/scans`: create a scan job.
- `GET /v1/scans/{id}`: retrieve scan state.
- `GET /v1/scans/{id}/findings`: list findings.
- `GET /v1/scans/{id}/report`: retrieve an export.
- `POST /v1/projects`: create a project.
- `GET /v1/projects`: list accessible projects.
- `GET /health`: service health.

All endpoints except health require authentication and authorization. Request and response schemas must be versioned and validated. Pagination and bounded response sizes are required for list endpoints.

## 7. Storage model

Core entities:
- Organization.
- User and membership.
- Project.
- Scan job.
- Scan target and scope.
- Finding.
- Rule and rule-set version.
- Report artifact.
- Audit event.

Use tenant-scoped ownership checks in every data-access path. Never rely only on client-supplied organization identifiers. Define retention and deletion behavior before storing customer results.

## 8. Error and status model

Scan jobs should use explicit states:
- queued
- validating
- running
- completed
- completed_with_errors
- failed
- cancelled

Errors must be machine-readable and must not expose credentials, internal filesystem paths, database secrets, or sensitive target data unnecessarily.

## 9. Versioning and compatibility

- Version public API paths.
- Version finding schemas and rule sets.
- Record engine and data-source versions in each scan.
- Define compatibility policy before stable releases.
- Preserve old report readability or provide documented migrations.
- Pin dependencies through the lockfile for application builds.

## 10. Architecture decision records

Significant decisions must be recorded under `docs/adr/` using:
- Context.
- Decision.
- Alternatives considered.
- Security and operational consequences.
- Migration or rollback plan.

No ADR directory is required until the first decision needs recording.
