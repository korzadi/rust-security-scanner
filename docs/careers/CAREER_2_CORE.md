# Career 2 — Core Scan Model and Orchestration Completion Report

## Scope completed

- Versioned core model: `Finding`, `RuleMetadata`, `RuleCatalog`, `Location`, `Evidence`, `Diagnostic`, `Dependency`, `EngineRunInfo`, `ScanSummary`, `ToolInfo`, `ScanReport`.
- Separate `Severity` (ordered) and `Confidence` enums; `FindingCategory`, `FindingStatus`, `ScanStatus` lifecycle with validated transitions, `EngineStatus`, `DiagnosticLevel`.
- Deterministic finding IDs (`RSS-<CATEGORY>-<16 hex>`), deterministic finding sorting and de-duplication.
- Runtime contracts: `ScanTarget`, `ScanRequest`, `ScanLimits`, `ScanContext`, `CancellationToken`, `Engine` trait, `EngineOutput`, `ScanInput`, `RepositorySnapshot`.
- `ScanOrchestrator`: validation, applicability filtering, disabled engines, bounded concurrency via `JoinSet`, overall timeout, cooperative cancellation, engine error containment, partial results, centralized redaction, report assembly.
- Stable schema fixture `tests/fixtures/finding_v1.json` and compatibility integration tests.
- ADR: `docs/adr/0001-core-contracts-and-orchestration.md`.

## Files changed

- `crates/rss-core/src/{model,context,cancel,clock,engine,repository,orchestrator,lib,config}.rs`
- `crates/rss-core/Cargo.toml`, `crates/rss-core/tests/schema_compat.rs`
- `crates/rss-core/src/orchestrator.rs` tests (concurrency, cancellation, timeout, failures, determinism, redaction)
- `tests/fixtures/finding_v1.json`
- `Cargo.toml`, `Cargo.lock` (tokio, async-trait, uuid, time)
- `docs/adr/0001-core-contracts-and-orchestration.md`

## Design decisions

- See ADR-0001. Key points: deterministic IDs, bounded `JoinSet` orchestration, error escalation via diagnostics, centralized report redaction, and immutable bounded snapshots.
- Engine failures do not crash the scan; cancellation returns a `Cancelled` report with partial findings; overall timeout marks timed-out engines and a failed scan when nothing completed.

## Tests executed and results

Commands (2026-12-18):

```bash
cargo fmt --all
CARGO_BUILD_JOBS=2 cargo test --workspace --all-targets
CARGO_BUILD_JOBS=2 cargo clippy --workspace --all-targets -- -D warnings
```

Results:

- `rss-core` unit tests: 59 passed, 0 failed. Includes:
  - lifecycle transition bounds, severity/confidence separation, stable wire enums;
  - rule validation and duplicate-id rejection;
  - deterministic finding IDs and fixture roundtrip;
  - report redaction removes synthetic AWS credential;
  - orchestrator aggregation, determinism, disabled engines, unauthorized target rejection before engine invocation, missing snapshot rejection, engine error containment, all-fail status, cancellation before/while running, overall timeout, bounded concurrency (max active <= 2), snapshot diagnostic redaction.
- `rss-core` schema compatibility tests: 3 passed, 0 failed.
- `rss-cli` integration tests: 7 passed, 0 failed (regression).
- `cargo clippy ... -D warnings`: clean.

## Security checks performed

- Target URL validation rejects non-HTTP(S) schemes, embedded credentials and missing hosts.
- URL targets require explicit authorization before any engine runs.
- Cancellation/timeouts interrupt slow engines; concurrency bounded.
- Orchestrator re-redacts all engine findings, diagnostics, dependencies, metadata and limitations, plus snapshot diagnostics.

## Known limitations

- No concrete scanner engines yet; `rss discover` CLI and engines arrive in Careers 3–6.
- No network/SSRF checks yet (Career 7).

## Acceptance gate: PASSED

- Invalid inputs rejected safely; serialization stable and tested; cancellation/resource limits tested; no scanner-specific claims.

## Commit

- `098314f` — `feat: implement core scan contracts, lifecycle, limits, cancellation and orchestration (career 2)`
