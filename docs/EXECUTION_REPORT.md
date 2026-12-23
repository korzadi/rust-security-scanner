# RSS Project Execution Report

Maintained by the principal engineering agent after every verified career.
Percentages are only reported for scope that is implemented, integrated, and verified by executed tests.

| Field | Value |
| --- | --- |
| Current career | 8 — Reporting and CI/CD (completed); preparing Career 9 |
| Branch | `main` |
| Product completion verified | ~65% (foundation, core orchestration, local discovery, secret detection, SCA Cargo/npm inventory + OSV matching CLI, initial SAST Rust/JS-TS/Python, passive DAST engine + `rss web-scan`, JSON/SARIF/HTML reporting + filters + CI exit policy; cloud/MCP/AI/release pending) |
| Blockers | External commercial validation (Gates A–C) and release signing keys are outside this environment; no technical blocker. Environment note: this machine's command sandbox denies chmod/unix-socket syscalls and breaks egress; the test suite and network-dependent steps run outside it. |

## Career status

| Career | Status | Verification evidence |
| --- | --- | --- |
| 0 Baseline | Completed (gate passed) | `docs/careers/CAREER_0_BASELINE.md`, commit `ccb26a1` |
| 1 Engineering foundation | Completed (gate passed) | `docs/careers/CAREER_1_FOUNDATION.md`, commit `ad5fbd3`, 33 tests passed, clippy clean |
| 2 Core scanning engine | Completed (gate passed) | `docs/careers/CAREER_2_CORE.md`, commit `098314f`, 69 tests passed, clippy clean |
| 3 CLI and repository discovery | Completed (gate passed) | `docs/careers/CAREER_3_CLI_DISCOVERY.md`, commit `f28b338`, 87 tests passed, fmt/clippy clean, development install verified |
| 4 Secret detection | Completed (gate passed) | `docs/careers/CAREER_4_SECRETS.md`, commit `f7801ea`, 110 tests passed, fmt/clippy clean, positive/negative corpus evaluation (12/12 recall, 0 FP), installed `rss scan` verified |
| 5 SCA | Completed (gate passed) | `docs/careers/CAREER_5_SCA.md`, commit `7ef27cb`, 151 tests passed, fmt/clippy clean, installed `rss scan` verified with offline OSV cache fixture |
| 6 SAST | Completed (gate passed) | `docs/careers/CAREER_6_SAST.md`, commits `d9c8b28`, `733ec20`, `8d5eaa2`, 175 tests passed, fmt/clippy clean, positive corpus 12/12, negative corpus 0 FP, installed `rss scan` verified |
| 7 Passive DAST | Completed (gate passed) | `docs/careers/CAREER_7_DAST.md`, commit `11e8e5a`, 233 tests passed, fmt/clippy clean, installed `rss web-scan` verified against a loopback lab incl. `--confirm-authorized` refusal path |
| 8 Reporting and CI/CD | Completed (gate passed) | `docs/careers/CAREER_8_REPORTING.md`, commit `ad28206`, 265 tests passed, fmt/clippy clean, installed CLI emits valid SARIF and escaped HTML, end-to-end exit-code tests for policy paths |
| 9 Cloud API, agent, MCP, AI, integrations, web UI | Not started | — |
| 10 Hardening and release | Not started | — |

## Tests executed (cumulative)

| Career | Command | Result |
| --- | --- | --- |
| 1 | `cargo fmt --all`; clippy; `cargo test --workspace --all-targets` | pass: 33 tests |
| 2 | `cargo fmt --all`; clippy `-D warnings`; `cargo test --workspace --all-targets` | pass: 69 tests (59 core unit + 3 schema compat + 7 CLI) |
| 3 | `cargo fmt --all -- --check`; clippy `-D warnings`; `cargo test --workspace --all-targets`; `cargo install --path crates/rss-cli --root /tmp/rss-cli-install --debug` | pass: 87 tests (71 core unit + 3 schema compat + 7 CLI basics + 6 CLI discover); install verified (`rss 0.1.0`) |
| 4 | `cargo fmt --all -- --check`; clippy `-D warnings`; `cargo test --workspace --all-targets`; `cargo install --path crates/rss-cli --root /tmp/rss-cli-install --debug`; installed `rss scan` JSON/progress end-to-end | pass: 110 tests (71 core unit + 3 schema compat + 13 secrets unit + 4 secrets eval + 7 CLI basics + 6 CLI discover + 6 CLI scan); positive eval 12/12 recall, negative eval 0 FP; installed scan exit 0, 12 findings, no secret leaks |
| 5 | `cargo fmt --all -- --check`; clippy `-D warnings`; `cargo test --workspace --all-targets`; `cargo install --path crates/rss-cli --root /tmp/rss-cli-install --debug`; installed offline `rss scan` JSON/text against cached synthetic OSV fixture | pass: 151 tests (71 core unit + 3 schema compat + 31 SCA unit + 7 SCA engine fixtures + 13 secrets unit + 4 secrets eval + 7 CLI basics + 6 CLI discover + 3 CLI SCA + 6 CLI scan); installed scan exit 0, finding `RSS-SCA-002`/`GHSA-demo-1`, dependency advisory ids and freshness/source metadata visible, no raw synthetic secret leakage |
| 6 | `cargo fmt --all -- --check`; clippy `-D warnings`; `cargo test --workspace --all-targets`; `cargo install --path crates/rss-cli --root /tmp/rss-cli-install2 --debug`; installed `rss scan` JSON against SAST positive/negative fixtures | pass: 175 tests (71 core unit + 3 schema compat + 17 SAST unit + 3 SAST eval + 13 secrets unit + 4 secrets eval + 31 SCA unit + 7 SCA engine fixtures + 7 CLI basics + 6 CLI discover + 3 CLI SCA + 6 CLI scan + 4 CLI SAST); SAST positive eval 12/12 recall, 0 FP; negative eval 5 files, 1 unsupported skipped, 0 findings; installed scan exit 0 with 12 SAST findings and clean fixture exit 0 |
| 7 | `cargo fmt --all -- --check`; clippy `-D warnings`; `cargo test --workspace --all-targets`; `cargo install --path crates/rss-cli --root $TMPDIR/rss-cli-install7 --debug --offline`; installed `rss web-scan` JSON/text against a loopback lab, plus a run without `--confirm-authorized` | pass: 233 tests (72 core unit incl. dast allowed_ports + 3 schema compat + 29 DAST unit + 17 DAST engine + 7 DAST lab + 13 secrets unit + 4 secrets eval + 31 SCA unit + 7 SCA engine fixtures + 17 SAST unit + 3 SAST eval + 7 CLI basics + 6 CLI discover + 3 CLI SCA + 6 CLI scan + 4 CLI SAST + 4 CLI web-scan); installed web-scan completed with 5 findings (001/004/005/006/011), unauthorized run refused with exit 2 and no network activity |
| 8 | `cargo fmt --all -- --check`; clippy `-D warnings`; `cargo test --workspace --all-targets`; `cargo install --path crates/rss-cli --root $TMPDIR/rss-cli-install8 --debug --offline`; installed `rss scan --format sarif|html|json` against a critical-secret fixture | pass: 265 tests (72 core unit + 3 schema compat + 26 report unit + 13 secrets unit + 4 secrets eval + 17 SAST unit + 3 SAST eval + 31 SCA unit + 7 SCA engine fixtures + 29 DAST unit + 17 DAST engine + 7 DAST lab + 7 CLI basics + 6 CLI discover + 3 CLI SCA + 6 CLI scan + 4 CLI SAST + 6 CLI reporting + 4 CLI web-scan); default policy exits 1 on critical findings, fail_on=none exits 0, ignored rules keep findings visible, discover rejects sarif/html with exit 2 |

## Security checks

- Config safety validation tests (Career 1).
- Redacting logging writer tests (Career 1).
- Target URL/authorization validation, cancellation/timeout, concurrency cap, and report/diagnostic redaction tests (Career 2).
- Discovery symlink/path-escape tests, permission-bit validation, entry/depth/size/count/total-byte limits, forbidden path-traversal config tests, output redaction and terminal control-character escaping tests (Career 3).
- Secret detection per-rule positive/negative isolation tests, entropy bounds/manifest skip tests, fingerprint-only evidence checks, fixture serialization and CLI stdout/stderr/progress redaction checks, unknown-exclusion diagnostic redaction, hostile filename terminal escaping, cancellation checkpoint test (Career 4).
- SCA safe TOML/JSON parsing with no command execution, hostile name/version validation, inventory/diagnostic/depth/finding/detail limits, URL-bound atomic 64 MiB bounded cache load/save statuses, rustls OSV client with redirects disabled/timeouts/8 MiB response cap/query chunking/pagination/ID validation, advisory reference/HTML control-character sanitization and central redaction, prompt-injection/terminal-escape adversarial mock advisory test, cancellation during network request, unsupported ecosystem/missing lockfile/malformed file diagnostics, data-source/advisory license provenance and added-dependency license review (Career 5).
- SAST language-aware comment/string masking, per-rule positive/negative isolation, independent positive/negative fixture evaluation, unsupported-language diagnostics, bounded snippets and findings, cancellation checkpoints, CLI JSON/text visibility and disabled-engine behavior (Career 6).
- DAST network safety policy (metadata/private/documented/multicast/reserved/IPv4-mapped IPv6 classification), mandatory authorization acknowledgement at CLI/core/engine layers, per-hop DNS re-resolution with address pinning, redirect re-validation with blocked hops never contacted, `no_proxy` transport isolation, pinned-connection enforcement, evidence redaction without cookie values or response bodies, bounded response/header/cookie caps, cancellation checkpoints and installed-CLI refusal path (Career 7).

## Known defects / limitations

- Secret rules are shape-based and cannot validate credential liveness; small synthetic evaluation shows 12/12 recall and 0 FP on benign fixtures only, not a real-world benchmark. Full limitations in `docs/SECRET_RULES.md`.
- SCA supports only Cargo (crates.io) and npm manifests/lockfiles, explicit version lists and OSV `SEMVER` ranges; stale/unavailable/unsupported data and range types are diagnosed rather than treated as clean. License metadata comes only from npm lockfile fields (not legal classification); synthetic fixtures are not a real-world benchmark. Full limitations in `docs/SCA_ENGINE.md`.
- SAST supports only 12 line-oriented rules for Rust, JavaScript/TypeScript and Python; no AST parsing, type inference, taint/data-flow analysis or broad language coverage is claimed. Full limitations in `docs/SAST_RULES.md`.
- DAST checks are passive observations of a single authorized URL target and its redirect chain (GET-only, no auth flows, injection testing or crawling); TLS observations cannot test legacy protocol versions (<1.2) and do not analyze chains/revocation; header rules are presence-based. Full limitations in `docs/DAST_ENGINE.md`.
- Cloud API/MCP/AI/integrations/web UI are not implemented yet; SARIF rule `helpUri` uses the first finding reference and package findings without manifest paths omit physical locations. Full details in `docs/REPORTING.md`.
- Central redaction is verified for local CLI/report output; cloud API/MCP/persistence output paths remain to be implemented and tested in Careers 8–9.
- OSV requests send package ecosystem/name/version of resolved dependencies unless `sca.offline = true`; source code is not uploaded.
- Capability-handle traversal to fully close concurrent filesystem race windows is deferred to Career 10 hardening (documented in ADR-0002).
- `README.md` still describes initial development status; updated at release hardening.

## Next executable task

Career 9: cloud API, local agent, MCP server, external MCP client, AI provider abstraction and platform integrations (optional cloud architecture with tenant isolation, per docs/MCP_AND_INTEGRATIONS.md).
