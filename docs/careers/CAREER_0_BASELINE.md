# Career 0 — Repository Baseline and Requirements Traceability

Date: 2026-12-18
Branch: `main` (default; tracks `origin/main`)
Baseline commit: `e50138f` ("docs: document MCP and external platform integrations")
Working tree at audit: clean

## 1. Baseline report

### 1.1 Repository inventory

The repository at baseline contains documentation only:

| Path | Purpose |
| --- | --- |
| `README.md` | Product overview and documentation links |
| `docs/README.md` | Documentation index and project-wide rules |
| `docs/PRODUCT_SPEC.md` | Product identity, scope, finding contract, MVP gate |
| `docs/ARCHITECTURE.md` | Modular architecture, proposed workspace, API and storage model |
| `docs/SECURITY_MODEL.md` | Threat model, trust boundaries, required controls, release blockers |
| `docs/MCP_AND_INTEGRATIONS.md` | MCP server/client, AI provider and platform integration requirements |
| `docs/DEVELOPMENT_ROADMAP.md` | Careers 0–10, acceptance gates, completion report template |

There is no existing source code, Cargo manifest, test, workflow, or dependency to preserve.
Existing documentation and Git history are preserved untouched.

### 1.2 Environment and toolchain

| Item | Observed value |
| --- | --- |
| OS | Linux `axyron-Sarien` 7.0.0-44-generic, Ubuntu 24.04 userland, x86_64 |
| CPU / memory | 8 cores, 7.6 GiB RAM (≈1.9 GiB available during audit) |
| Disk | 157 GiB free on working volume |
| Rust | `rustc 1.100.1 (20ddd0171 2026-11-25)` |
| Cargo | `cargo 1.100.1 (3acc79c0f 2026-11-05)` |
| Components | `rustfmt 1.11.0-stable`, `clippy 0.1.100` |
| Installed targets | `x86_64-unknown-linux-gnu` |
| Git | 2.43.0, user `korzadi <korzadi03@gmail.com>`, remote `origin` = GitHub HTTPS |
| Auxiliary tools | `sqlite3 3.45.1`, PostgreSQL 16 client and local server (accepting connections), Node 22.24, Python 3.12, Docker (daemon responsive), curl, jq |
| Network | crates.io index/download, GitHub API, npm registry reachable |
| Agents/skills | Subagent types available for architecture, implementation, security, QA, review and documentation. No MCP server is configured for this session and none is required. |

Because available memory is limited, build commands will use `CARGO_BUILD_JOBS=2`
where needed to avoid OOM while keeping determinism.

### 1.3 Repository conventions confirmed

1. Primary implementation language is Rust (edition 2021, stable toolchain).
2. Work occurs on `main`; no automatic feature branches, backups, or duplicate repositories.
3. Commit messages are descriptive and conventional (e.g., `docs:`, `feat:`, `test:`, `ci:`).
4. Each career is committed only after implementation and tests pass its acceptance gate.
5. Product name is **Rust Security Scanner (RSS)**. No unrelated branding may appear.
6. Local scanning must work without cloud connectivity; source upload is opt-in and off by default.
7. Secrets, credentials, customer data, and raw secret values must never be committed, logged, or reported.
8. Reports and serialized contracts are versioned; public API paths are under `/v1`.
9. No empty placeholder crates; every workspace crate ships working code and tests.
10. Synthesized test secrets are clearly synthetic and stored only in dedicated fixtures.

### 1.4 Open decisions at baseline

| ID | Decision | Resolution path |
| --- | --- | --- |
| D-1 | Project license (README says TBD) | Resolve during Career 10 license review after dependency license inventory; pilot can proceed under evaluation terms until then. |
| D-2 | Initial supported ecosystems for SCA | Career 5: Cargo and npm lockfiles (structured, deterministic, testable), explicit diagnostics for unsupported lockfiles. |
| D-3 | Initial SAST language/rule scope | Career 6: Rust, JavaScript/TypeScript, Python with pattern rules, fixture-backed and documented limitations. |
| D-4 | Cloud persistence driver | Career 9: SQLx with SQLite for local/tests and PostgreSQL for hosted deployment via a shared SQL abstraction. |
| D-5 | Cloud scan execution model | Career 9: local-first agent execution pulling tenant-scoped jobs; API never accepts shell commands or arbitrary server paths. |
| D-6 | Release signing infrastructure | Career 10: checksums are generated; artifact signing is documented as requiring external key material (not fabricated). |
| D-7 | Commercial validation gates A–C | Not achievable from an engineering environment alone (requires prospects/pilots/payment). Tracked as external product work, not claimed complete. |

## 2. Requirements traceability

Status values are `planned` until implemented and verified in the cited career.

| ID | Requirement (source) | Verification | Career | Status |
| --- | --- | --- | --- | --- |
| REQ-FOUND-1 | Rust workspace with real crate boundaries (ARCH §3) | `cargo metadata`, workspace build | 1 | verified |
| REQ-FOUND-2 | CLI help/version, config validation, structured errors (ROADMAP C1) | unit + CLI integration tests | 1 | verified |
| REQ-FOUND-3 | Logging with centralized redaction (SEC §3, PRD §8) | log redaction test with synthetic secret | 1 | verified |
| REQ-FOUND-4 | CI for fmt, clippy, tests, build (ROADMAP C1) | workflow files and locally executed commands | 1, 10 | implemented; local fmt/clippy/test verified, remote CI pending push/release build Career 10 |
| REQ-CORE-1 | Versioned scan context/report/finding/rule contracts (ARCH §9) | serialization compatibility tests | 2 | verified |
| REQ-CORE-2 | Severity and confidence are separate dimensions (PRD §7) | model/serialization tests | 2 | verified |
| REQ-CORE-3 | Cancellation, timeouts, resource limits (ROADMAP C2) | executed cancellation/timeout tests | 2 | verified |
| REQ-CORE-4 | Stable deterministic finding IDs and ordering | determinism tests | 2 | verified |
| REQ-DISC-1 | Repository discovery with exclusions and supported manifest/lockfile detection (ROADMAP C3) | temp-repo integration tests | 3 | verified |
| REQ-DISC-2 | Path traversal and symlink escape protection (SEC §3) | hostile fixture tests | 3 | verified |
| REQ-DISC-3 | File count, size, depth, total-byte limits reported honestly (SEC §3) | limit tests + diagnostics | 3 | verified |
| REQ-CLI-1 | JSON output and stable documented exit codes (PRD §5.6) | CLI integration tests | 3 | verified |
| REQ-CLI-2 | `rss scan` orchestrates engines with redacted JSON/text reports and stable exit codes | CLI integration + installed-binary checks | 4 | verified |
| REQ-SECRET-1 | Documented credential patterns + tested rules | positive/negative fixtures per rule | 4 | verified (12 rules, isolated positive/negative tests + corpus) |
| REQ-SECRET-2 | High-confidence entropy heuristic with documented thresholds (ROADMAP C4) | entropy unit tests + eval fixtures | 4 | verified (optional heuristic documented; threshold/min-length/bounds tests) |
| REQ-SECRET-3 | Configurable exclusions with visible warnings (PRD §5.3) | exclusion tests | 4 | verified (rule exclusions, path globs, redacted warnings) |
| REQ-SECRET-4 | Central redaction before output/persistence; no raw secret exposure (SEC §3) | terminal/log/report/API/MCP redaction tests | 4–9 | in progress (local verified C4; output paths pending C8–9) |
| REQ-SECRET-5 | Secret fingerprinting without raw value | fingerprint test + report inspection | 4 | verified |
| REQ-SCA-1 | Discover and parse Cargo and npm manifests/lockfiles; direct/transitive inventory (ROADMAP C5) | fixture lockfile tests | 5 | verified (Cargo/npm manifests+lockfiles, direct/transitive, non-registry/local handling, limits, malformed errors) |
| REQ-SCA-2 | Real vulnerability data source (OSV) with offline cache and freshness metadata (PRD §5.2) | mock-source tests + cache metadata tests | 5 | verified (OSV querybatch/detail mock tests, bounded client, atomic URL-bound cache, fresh/stale/offline/incomplete metadata) |
| REQ-SCA-3 | Advisory version-range evaluation with vulnerable/non-vulnerable tests | range evaluator unit tests | 5 | verified (strict SemVer/OSV SEMVER ranges + explicit version lists; vulnerable, fixed, unrelated, withdrawn fixtures) |
| REQ-SCA-4 | Unsupported ecosystems and unavailable/stale data reported, never silently clean | diagnostics tests | 5 | verified (unsupported ecosystem/missing lockfile/malformed/file/cache/source/stale/range diagnostics) |
| REQ-SCA-5 | Remediation and license metadata where supported (PRD §5.2) | fixtures + report assertions | 5 | verified (fixed-version/no-fix remediation, agent/source/range evidence, npm license metadata only; no legal classification) |
| REQ-SAST-1 | Documented SAST rule catalogue with metadata/severity/confidence/remediation (PRD §5.1) | rule catalogue tests | 6 | verified (12 rules, catalogue validation, CWE references, metadata) |
| REQ-SAST-2 | Positive and negative fixture per shipped rule | per-rule fixture tests | 6 | verified (12 positive/negative rule fixtures plus independent corpus) |
| REQ-SAST-3 | Source file/line evidence and independent evaluation suite | integration/eval report | 6 | verified (file/line/column evidence; 12/12 positive corpus recall, 0 negative-corpus FP) |
| REQ-SAST-4 | Honest language coverage limits | docs + unsupported diagnostics | 6 | verified (Rust/JS-TS/Python only; unsupported-language warning and limitations documented) |
| REQ-DAST-1 | Explicit authorization acknowledgement and HTTP/HTTPS-only target validation (PRD §5.4) | validation/authorization tests | 7 | planned |
| REQ-DAST-2 | IPv4/IPv6 prohibited destination policy with SSRF protections (SEC §3) | policy tests for all ranges | 7 | planned |
| REQ-DAST-3 | DNS revalidation and redirect destination enforcement (DNS rebinding) | redirect/rebinding tests | 7 | planned |
| REQ-DAST-4 | Bounded timeouts, sizes, redirects, concurrency; no destructive testing | limit tests + code review | 7 | planned |
| REQ-DAST-5 | Passive TLS, header, cookie and redirect checks | local lab integration tests | 7 | planned |
| REQ-REPORT-1 | Canonical JSON report with schema version (PRD §5.5) | JSON validation tests | 8 | planned |
| REQ-REPORT-2 | SARIF 2.1.0 export validated against format | schema validation test | 8 | planned |
| REQ-REPORT-3 | Self-contained HTML report with safe escaping (SEC threats) | XSS/malicious-content tests | 8 | planned |
| REQ-REPORT-4 | Filters by severity/category/status and redaction in all reports | filter/redaction tests | 8 | planned |
| REQ-POLICY-1 | Configurable CI fail-on policy and exit semantics | policy + CLI tests | 8 | planned |
| REQ-CI-1 | GitHub Actions and GitLab CI integration examples | documented configs + dry-run | 8, 10 | planned |
| REQ-API-1 | Authenticated API with orgs/projects/scans/findings/reports (ARCH §6) | API integration tests | 9 | planned |
| REQ-API-2 | Authorization and tenant isolation on every resource path (SEC §3) | cross-tenant test matrix | 9 | planned |
| REQ-API-3 | Pagination, request-size, rate/concurrency limits, quotas | abuse-limit tests | 9 | planned |
| REQ-API-4 | Audit events without secrets | audit assertions | 9 | planned |
| REQ-AGENT-1 | Secure enrollment, scoped credentials, revocation (ROADMAP C9) | enrollment/revocation tests | 9 | planned |
| REQ-AGENT-2 | Local scan execution, redacted finding submission, source upload opt-in only | agent end-to-end tests | 9 | planned |
| REQ-MCP-1 | Functional MCP server with the 9 specified tools over stdio and Streamable HTTP | protocol integration tests | 9 | planned |
| REQ-MCP-2 | Per-call authz, strict schemas, scopes, output limits, redaction, audit, revocation | MCP security test suite | 9 | planned |
| REQ-MCP-3 | Optional external MCP client disabled by default with allowlists/timeouts | mock external server tests | 9 | planned |
| REQ-AI-1 | Optional provider abstraction; deterministic detection unchanged; no source/secret egress without opt-in | mock provider tests | 9 | planned |
| REQ-INT-1 | GitHub/GitLab issue + webhook integrations with scoped tokens, dedup, redaction | mock HTTP integration tests | 9 | planned |
| REQ-UI-1 | Minimal web interface for project, scan and finding visibility (PRD §6) | HTTP/static asset tests | 9 | planned |
| REQ-HARD-1 | Full test/security suite, dependency/license audit, performance evaluation | executed commands + reports | 10 | planned |
| REQ-HARD-2 | Clean installation, upgrade/migration test, release artifacts and checksums | install/package scripts + evidence | 10 | planned |
| REQ-HARD-3 | User/pilot docs, known-issues register, release decision | document review | 10 | planned |
| REQ-HARD-4 | No unresolved release-blocking security defects (MVP gate) | security review report | 10 | planned |

## 3. Initial risk register

| ID | Risk | Impact | Likelihood | Mitigation / control | Status |
| --- | --- | --- | --- | --- | --- |
| R-01 | Secret leakage through logs, reports, errors, API or MCP output | Critical | Medium | Central redactor; fingerprinting; never store raw values; redaction tests on every output path; body/error sanitization | mitigated for local CLI/report output (Career 4); cloud/API/MCP outputs pending Career 9 |
| R-02 | Symlink/path traversal reads host files during repository scans | High | Medium | Canonicalize root; `symlink_metadata`; never follow links; bounded walking; hostile fixture tests | mitigated in local repository discovery (Career 3); open for remaining input paths (archives/DAST) |
| R-03 | Resource exhaustion (huge files, many files, deep dirs, slow targets) | High | Medium | Explicit limits, timeouts, cancellation token, bounded concurrency, streaming read limits | mitigated in core orchestration, discovery, secret engine, SCA inventory/cache/HTTP bounds and SAST finding/snippet bounds (Careers 2–6); open for later engines/DAST |
| R-04 | SSRF / DNS rebinding / redirect bypass in DAST or webhooks | Critical | Medium | Resolve+classify every address; pin resolved addresses; revalidate redirects; block IPv4/IPv6 non-global ranges including metadata; dedicated tests | open |
| R-05 | Cross-tenant data access in cloud API/MCP | Critical | Medium | Tenant ID derived from authenticated token; org filter on every query; 404 for foreign resources; cross-tenant test matrix | open |
| R-06 | Credential theft/replay or over-privileged MCP/agent tokens | High | Medium | Random 256-bit tokens, SHA-256 at rest, scopes, expiration, revocation, HTTPS-only remote, audit logs, no secrets in logs | open |
| R-07 | Prompt injection from repo content/findings/external MCP/model output | High | Medium | Treat all content as untrusted data; deterministic rules; strict JSON schemas; no instruction execution; output redaction and limits; model/external integrations opt-in | partially mitigated: secret findings fingerprint-only and advisory text sanitized/treated as data (Careers 4–5); full MCP/model/integration controls pending Careers 9–10 |
| R-08 | False negatives/positives misrepresented as full coverage | High | High | Documented rule/ecosystem/language boundaries; diagnostics for unsupported/stale data; fixtures/eval; explicit non-guarantee statement | secret rules, SCA and SAST coverage limits and synthetic fixtures documented (Careers 4–6); DAST coverage limits pending Career 7 |
| R-09 | Vulnerable or incompatible dependencies/licenses | High | Medium | Pin lockfile; dependency/license audit script; review transitive crates and advisories; document open license decision | partially mitigated: new SCA dependency (`reqwest`/transitive licenses) and OSV/RustSec/GitHub data-source licensing reviewed (Career 5); full workspace license/advisory audit and project license decision pending Career 10 |
| R-10 | Malicious report content causes XSS in HTML | High | Medium | Escape every dynamic field; CSP meta; no untrusted HTML injection; malicious fixture tests | open |
| R-11 | Build memory pressure in constrained environment | Medium | Medium | Limit build jobs; avoid unnecessary heavy dependencies; release builds verified | open |
| R-12 | External commercial validation (prospects/pilots/payment) cannot be executed autonomously | Medium | High | Deliver pilot-ready technical package and onboarding; record Gates A–C as external blockers, not claimed complete | open/blocked externally |
| R-13 | Artifact signing keys unavailable | Medium | High | Produce checksums and documented verification; mark signing as pending key custody | open |

## 4. Career 0 acceptance gate

- Existing work preserved: **passed** (no files modified before this report; baseline clean).
- Requirements testable and unambiguous: **passed** (traceability table above; each item references a future automated or documented verification).
- Open decisions explicitly recorded: **passed** (D-1…D-7).
- Baseline commit: this report is committed as the Career 0 deliverable.

Next executable task: Career 7 — passive web/API assessment with authorization validation, network-safety controls and bounded non-destructive checks.
