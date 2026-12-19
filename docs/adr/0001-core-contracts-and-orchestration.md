# ADR-0001: Core Contracts and Bounded Scan Orchestration

## Context

All RSS adapters (CLI, cloud API, agent, MCP) must share one set of versioned
scan, finding, rule and report contracts. Scans operate on untrusted inputs and
must honor timeout, cancellation, concurrency and resource limits without
losing deterministic output.

## Decision

- `rss-core` owns all serializable contracts: `Finding`, `RuleMetadata`,
  `Location`, `Evidence`, `Diagnostic`, `Dependency`, `ScanReport` and engine
  run information.
- Severity and confidence are separate enums. Severity ordering is
  `informational < low < medium < high < critical`; confidence is independent.
- Finding IDs are deterministic: `RSS-<CATEGORY>-<16 hex>` derived from schema
  version, category, rule id, location display key and an optional non-secret
  discriminator (e.g. secret fingerprint or advisory id).
- Rule metadata carries `rule_version` and engine name; the report carries the
  rule-set version and schema version (`1.0.0`). Findings are sorted by
  severity, category, rule id, location and id, then de-duplicated by id.
- Engines implement the async `Engine` trait. The `ScanOrchestrator` filters
  engines by target applicability and configuration, runs them with bounded
  concurrency (`scan.engine_concurrency`), and enforces an overall deadline and
  cooperative cancellation through `CancellationToken`.
- Engine failures are contained: a failing engine produces an error diagnostic
  and `ScanStatus::CompletedWithErrors` when another engine completed, or
  `Failed` when none completed. Cancellation yields `Cancelled`. Diagnostics of
  level `Error` escalate status to `CompletedWithErrors`.
- Every report is passed through centralized redaction before return.
- A `RepositorySnapshot` carries bounded UTF-8 file contents, manifests,
  lockfiles and diagnostics so engines never re-read untrusted paths.

## Alternatives considered

- Free-form JSON evidence/metadata maps: rejected for findings because typed
  evidence fields keep serialization stable and redaction deterministic.
- Unbounded `tokio::spawn` per engine: rejected; a `JoinSet` is capped by
  configured concurrency and aborted when cancellation or the deadline fires.
- Finding IDs derived from random UUIDs: rejected; deterministic IDs provide
  reproducible reports, stable CI deduplication and cloud correlation.

## Consequences

- Schema changes require a version bump and compatibility fixtures under
  `tests/fixtures/`.
- Engines must expose honest diagnostics for unsupported/truncated analysis.
- Panics in an engine task are caught as a `JoinError`, recorded as an error
  diagnostic and do not crash the process.

## Migration / rollback

Schema `1.0.0` is the first public contract; fixture
`tests/fixtures/finding_v1.json` pins serialization. Future incompatible changes
require a new schema version and a documented migration path.
