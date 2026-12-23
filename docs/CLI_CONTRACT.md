# CLI Command Contract

This document defines the stable command-line contract for Rust Security Scanner
(RSS). Commands not documented here are not implemented.

## Binary and configuration

- Binary name: `rss` (package `rss-cli`).
- Development install: `cargo install --path crates/rss-cli --locked`.
- Configuration file: `.rss.toml`, searched from the current working directory
  up through ancestors unless `--config <PATH>` is supplied.
- Configuration values and validation rules are defined in
  `crates/rss-core/src/config.rs`; unknown fields and unsafe values are rejected.
- Errors and diagnostics are written to stderr (or embedded in JSON output for
  `discover`) and are passed through centralized secret redaction. Terminal text
  output also escapes control characters from untrusted file names.

## Commands

```text
rss --help
rss --version
rss config validate [--config <PATH>]
rss config show [--config <PATH>]
rss config init [--output <PATH>] [--force]
rss discover [PATH] [--format text|json] [--config <PATH>] [--progress] [--verbose]
rss scan [PATH] [--format text|json|sarif|html] [--config <PATH>] [--progress]
rss web-scan <URL> --confirm-authorized [--format text|json|sarif|html] [--config <PATH>] [--progress]
```

### `rss discover`

Inspects a local repository directory using bounded, symlink-safe discovery.
It reports discovered text file metadata, supported manifests/lockfiles,
unsupported languages/formats, skipped entries, diagnostics and limitations.
It does **not** analyze file contents for vulnerabilities and never emits file
contents.

- `PATH` defaults to `.` and must resolve to an existing directory.
- `--format` defaults to `text`; `json` emits one schema-versioned JSON document
  on stdout. Diagnostics are part of the JSON document.
- `--config` overrides `.rss.toml` discovery.
- `--progress` writes start/completion progress lines to stderr. Progress and
  diagnostics never include file contents or raw secret values.
- `--verbose` lists every admitted file in text output (metadata only).
- A successful discovery exits `0`, even when unsupported or skipped entries are
  reported; callers must inspect `summary.truncated`, `unsupported`, `skipped`
  and `diagnostics` before treating coverage as complete.

Example:

```bash
rss discover . --format json
rss discover /path/to/repository --format text --verbose --progress
```

### `rss scan`

Runs repository discovery and then orchestrates the enabled analysis engines
against the bounded in-memory repository snapshot. In the current release the
applicable engines are `secrets` (Career 4), `sca` (Career 5) and `sast`
(Career 6). Disabled engines are
skipped via `scan.disabled_engines`; if no applicable engine is enabled the
scan fails with exit code `2`.

- `PATH` defaults to `.` and must resolve to an existing directory; discovery
  uses the same symlink-safe, bounded policy and limits as `rss discover`.
- `--format` defaults to `text`; `json` emits one versioned `ScanReport`
  document on stdout (`schema_version` `1.0.0`), `sarif` emits a SARIF 2.1.0
  log and `html` emits a standalone escaped HTML document (see
  `docs/REPORTING.md`). Reports are passed through centralized redaction
  before output and never contain raw matched secret values; findings carry
  only metadata, location, redacted evidence and a truncated SHA-256
  fingerprint.
- `--config` overrides `.rss.toml` discovery; the configuration is validated
  before scanning.
- `--progress` writes redacted start/engine/completion lines to stderr.
- Ctrl-C requests cooperative cancellation of discovery/analysis.
- A `Completed` scan exits `0` unless findings meet the `[policy].fail_on`
  threshold after filters, in which case the scan exits `1` (CI exit policy,
  see `docs/REPORTING.md`).
- `CompletedWithErrors`, `Failed`, `Cancelled` or timed-out scans exit `3`;
  invalid usage/configuration/path inputs exit `2`.
- Text output includes scan id/status/tool/timestamps/target, finding counts,
  engine statuses, findings (severity, confidence, rule id, category, title,
  location, summary, fingerprint, remediation), dependencies (ecosystem,
  name@version, directness, advisory ids, path, license when known),
  diagnostics, metadata and limitations. All untrusted text fields are redacted
  and control characters are escaped. JSON output relies on JSON string
  escaping and centralized redaction.
- Secret findings use rule metadata in `docs/SECRET_RULES.md`; SCA findings use
  `docs/SCA_ENGINE.md`; SAST findings use `docs/SAST_RULES.md`. Findings are
  sorted deterministically (severity, category, rule id, location, id) and
  deduplicated by id.
- SCA runs with `[sca]` configuration:

| Setting | Default | Meaning |
| --- | --- | --- |
| `sca.offline` | `false` | When true, SCA makes no OSV network requests and uses only local cache data; missing/stale data is reported. |
| `sca.cache_path` | OS cache dir `rss/advisories.json` | Local advisory cache path (`RSS_CACHE_DIR` / `XDG_CACHE_HOME` override base directory). |
| `sca.fresh_hours` | `24` | Cached query freshness window (1–720 hours); older results are stale. |
| `sca.timeout_seconds` | `20` | Per-request OSV HTTP timeout (1–120 seconds). |
| `sca.osv_base_url` | `https://api.osv.dev` | OSV API base URL (`http`/`https`, host required, no credentials). |

  SCA parsing errors (malformed manifest/lockfile) are error diagnostics and
  yield `completed_with_errors` with exit `3`; unsupported ecosystems,
  unresolved manifest declarations, stale/unavailable advisory data and invalid
  entries are warnings/info that leave a `completed` scan at exit `0` while
  remaining visible in diagnostics and metadata. SCA never executes package
  managers/build scripts.

Example:

```bash
rss scan . --format json
rss scan /path/to/repository --progress
```

### `rss web-scan`

Runs bounded, passive web/API checks against one explicitly authorized URL
target through the `dast` engine (Career 7). Only non-destructive GET requests
are sent; no form submission, fuzzing, brute force or state-changing
interaction exists. All other engines are reported as skipped for URL targets.

- `<URL>` must use `http` or `https`, must include a hostname, must not embed
  credentials or fragments, and its effective port must be part of
  `[dast].allowed_ports` (default `80, 443`).
- `--confirm-authorized` is **required**: the command refuses to perform any
  network activity unless the operator explicitly confirms they are authorized
  to assess the target (exit `2`; no connection is attempted).
- `--format` defaults to `text`; `json` emits one versioned `ScanReport`
  document on stdout (`schema_version` `1.0.0`), passed through centralized
  redaction. Response bodies are never stored; cookie values never appear in
  findings or diagnostics (only cookie names and attribute flags).
- `--config` overrides `.rss.toml` discovery; the configuration is validated
  before scanning.
- `--progress` writes redacted progress lines to stderr.
- Ctrl-C requests cooperative cancellation between requests.
- Exit codes match `rss scan`: `Completed` exits `0` unless findings meet
  the CI policy (`1`); `CompletedWithErrors`/`Failed`/`Cancelled` exit `3`;
  invalid usage, configuration, policy rejection or missing authorization
  exits `2`.
- Network safety: every hop — including redirect destinations — is re-resolved
  and re-validated against the policy in `docs/DAST_ENGINE.md`. Cloud
  metadata addresses and hostnames are always blocked; private/loopback
  targets additionally require `dast.allow_private_targets = true`.
  Connections are pinned to policy-approved addresses and never routed
  through ambient proxies.
- DAST findings use rule metadata in `docs/DAST_ENGINE.md`; diagnostics use
  the `dast.*` codes listed below. Findings are sorted and deduplicated like
  all engines.

Example:

```bash
rss web-scan https://example.example --confirm-authorized --format json
rss web-scan http://127.0.0.1:8080/ --confirm-authorized --progress --config ./lab/.rss.toml
```

## Stable exit codes

| Code | Name | Meaning for RSS |
| --- | --- | --- |
| `0` | success | Requested operation completed. For `discover`/`scan`, inspect diagnostics/truncation/findings for coverage limits; findings alone do not change the exit code in this release. |
| `1` | policy failure | Reserved for scans where findings meet the configured failure policy (Career 8). |
| `2` | usage/config error | Invalid command line, configuration, target path, unsafe path, no applicable enabled engine or authorization denial. Nothing was scanned or analyzed. |
| `3` | scan error | Scan/discovery failed operationally, timed out, was cancelled, or completed with engine errors requiring non-zero execution status. |
| `4` | blocked | Reserved for actions blocked by a safety/authorization policy before execution. |

Exit codes are defined in `crates/rss-core/src/exit_codes.rs` and must remain
stable for CI integrations.

## Discovery safety policy

- The supplied root is canonicalized once. A symlink supplied as the root path
  is resolved to its canonical directory before traversal.
- Symbolic links found anywhere inside the discovered tree are never followed.
  They are recorded in `skipped` with reason `symlink`, and a
  `discovery.symlink_skipped` warning diagnostic is emitted.
- Every candidate file path is verified to remain under the canonical root and
  must resolve to the expected root-relative path before opening. Escapes or
  unexpected path resolution are skipped with `discovery.path_escape`.
- Only regular files are opened. FIFOs, sockets, devices and other special files
  are skipped without opening them (`special_file`).
- On Unix, directories must have read and at least one execute permission bit;
  files must have at least one read permission bit. Root directories without
  these bits are rejected before traversal; unreadable child entries are skipped
  with an error diagnostic. This remains enforced when running as root.
- Reads are bounded by `min(scan.max_file_size_bytes, remaining total budget) + 1`
  bytes and re-checked after reading so file growth cannot exceed limits.
- File contents are held only in the in-memory `RepositorySnapshot` passed to
  analysis engines. `DiscoveryReport` and CLI output contain metadata only.
- File names, paths, diagnostics, progress and text output pass through the
  central redactor; control characters are escaped in text output.
- Traversal order is deterministic (directory entries sorted by name; final
  lists sorted by relative path). BFS/depth limits are deterministic.

## Limits and exclusions

| Setting | Behavior | Diagnostic on skip/stop |
| --- | --- | --- |
| `scan.max_files` | Caps non-excluded regular file candidates processed; discovery stops when the next candidate would exceed it. | `discovery.max_files_exceeded` (sets `truncated=true`) |
| `scan.max_file_size_bytes` | Files larger than the limit are skipped. | `discovery.file_too_large` (`truncated=true`) |
| `scan.max_total_bytes` | Files that do not fit the remaining admitted-text byte budget are skipped. | `discovery.max_total_bytes_exceeded` (`truncated=true`) |
| `scan.max_depth` | Subdirectories encountered at or beyond the maximum directory depth are not descended. | `discovery.max_depth_exceeded` (`truncated=true`) |
| `scan.timeout_seconds` | Logical traversal deadline; exceeding it aborts with timeout (exit `3`). | Returned error |
| `scan.exclude_directories` | Single-segment entries match any directory basename (e.g. `target`, `node_modules`); entries containing `/` are matched relative to the root prefix. Excluded directories are not descended. | Counted in `summary.excluded_directories` |
| `scan.exclude_globs` | Relative-path globs after directory exclusions. `*` and `?` do not cross `/`; `**` crosses directories and `**/` also matches the root level. | Counted in `summary.excluded_files` |
| Internal guards | Directory visits capped at `clamp(max_files*8, 256, 1_000_000)`; processed entries capped at `clamp(max_files*8, 256, 2_000_000)`. | `discovery.directory_limit` / `discovery.entry_limit_reached` (`truncated=true`) |

Cancellation token cancellation returns `RssError::Cancelled` (exit `3`) via
`discover_repository_with_cancellation`.

## File classification

Supported source languages (baseline):

| Language | Extensions |
| --- | --- |
| `rust` | `.rs` |
| `javascript` | `.js`, `.jsx`, `.mjs`, `.cjs` |
| `typescript` | `.ts`, `.tsx` |
| `python` | `.py` |

Supported package metadata (baseline):

| Ecosystem | Manifest | Lockfiles |
| --- | --- | --- |
| `cargo` | `Cargo.toml` | `Cargo.lock` |
| `npm` | `package.json` | `package-lock.json`, `npm-shrinkwrap.json` |

Other recognized source languages (for example `go`, `java`, `kotlin`, `c`,
`cpp`, `csharp`, `ruby`, `php`, `swift`, `shell`, `sql`) and other recognized
package metadata (for example `go.mod`, `pom.xml`, `Gemfile`, `composer.json`,
`requirements.txt`, `pyproject.toml`, `yarn.lock`, `pnpm-lock.yaml`) are
classified as unsupported and listed in `unsupported` with a reason. They are
never silently treated as clean or supported.

Readable UTF-8 text that is not source, manifest or lockfile is classified
`other_text` (for example `.env`, README files, configuration). Binary or
non-UTF-8 files are skipped with reason `binary` and counted in
`summary.binary_files`. Unsupported source and metadata files remain available
as bounded text in the snapshot for future secret scanning, but are not claimed
as supported by language- or ecosystem-specific engines.

## JSON discovery document (`schema_version` `1.0.0`)

Top-level fields:

| Field | Meaning |
| --- | --- |
| `schema_version` | `"1.0.0"` canonical discovery/report schema version. |
| `tool` | `name`, `version`, `rule_set_version`. |
| `generated_at` | RFC 3339 UTC timestamp. |
| `root` | Canonical scan root (redacted). |
| `summary` | Counts: `total_files`, `supported_source_files`, `unsupported_source_files`, `manifests`, `lockfiles`, `unsupported_manifests`, `unsupported_lockfiles`, `other_text_files`, `unsupported_files`, `skipped_entries`, `binary_files`, `excluded_directories`, `excluded_files`, `total_bytes`, `truncated`. |
| `languages` | Map of detected source language to file count, including unsupported languages. |
| `manifests` / `lockfiles` | Sorted relative paths of supported manifests and lockfiles. |
| `files` | Admitted text file metadata: `path`, `kind`, optional `language`/`ecosystem`, `size_bytes`, `lines`. No contents. |
| `unsupported` | Objects with `path`, `kind`, optional language/ecosystem and explicit `reason`. |
| `skipped` | Objects with `path`, `kind` (`file`, `directory`, `symlink`, `other`) and `reason` (`symlink`, `binary`, `too_large`, `total_bytes_limit`, `depth_limit`, `permission_denied`, `unreadable`, `special_file`, `invalid_name`, `unsafe_path`, `entry_limit`). |
| `diagnostics` | Structured diagnostics with `level` (`info`, `warning`, `error`), `code`, `message`, optional `engine`, optional `context`. |
| `limitations` | Explicit non-guarantee and coverage limitation statements. |

`files[].kind` and `unsupported[].kind` values: `source`, `manifest`, `lockfile`,
`other_text`, `unsupported_source`, `unsupported_manifest`,
`unsupported_lockfile`.

## Discovery diagnostic codes

- `discovery.symlink_skipped` (warning)
- `discovery.invalid_name` (warning)
- `discovery.special_file_skipped` (warning)
- `discovery.max_depth_exceeded` (warning)
- `discovery.max_files_exceeded` (warning)
- `discovery.file_too_large` (warning)
- `discovery.max_total_bytes_exceeded` (warning)
- `discovery.directory_limit` (warning)
- `discovery.entry_limit_reached` (warning)
- `discovery.unsupported_files` (warning)
- `discovery.binary_files_skipped` (info)
- `discovery.permission_denied` (error, child entry)
- `discovery.entry_unreadable` (error)
- `discovery.file_unreadable` (error)
- `discovery.directory_unreadable` (error)
- `discovery.directory_entry_error` (error)
- `discovery.path_escape` (error)

## Secret-engine diagnostic codes

- `secrets.exclusions_configured` (warning, rule ids listed)
- `secrets.unknown_exclusion` (warning, configured value redacted)
- `secrets.paths_excluded` (warning, count of excluded files)
- `secrets.entropy_disabled` (info)

`ScanReport` JSON top-level fields: `schema_version`, `scan_id`, `tool`,
`target`, `status` (`queued`, `validating`, `running`, `completed`,
`completed_with_errors`, `failed`, `cancelled`), `started_at`, `completed_at`,
`duration_ms`, `engines` (name/version/status/count/message), `summary`
(severity/category/status counts and engine counts), `findings`, `diagnostics`,
`dependencies`, `metadata` and `limitations`. Finding and diagnostic shapes are
defined in `crates/rss-core/src/model.rs`. Secret-engine metadata keys include
`secrets.rules_evaluated`, `secrets.files_scanned`,
`secrets.files_entropy_eligible`, `secrets.excluded_files`,
`secrets.entropy_enabled`, `secrets.rule_set_version` and `limitations`.

## SCA-engine diagnostic codes

- `sca.unsupported_ecosystem` (warning), `sca.supported_ecosystems` (info)
- `sca.manifest_parse_error`, `sca.lockfile_parse_error` (error)
- `sca.manifest_invalid_entry`, `sca.lockfile_invalid_entry` (warning/error)
- `sca.lockfile_missing`, `sca.manifest_missing`, `sca.duplicate_lockfile`,
  `sca.lockfile_version_unknown`, `sca.lockfile_depth_limit` (warning)
- `sca.inventory_limit_reached` (error), `sca.diagnostics_truncated` (info)
- `sca.cache_unusable`, `sca.cache_write_failed`, `sca.cache_not_writable`
  (warning)
- `sca.advisory_source_unavailable` (warning)
- `sca.offline_cache_missing`, `sca.advisory_coverage_incomplete`,
  `sca.advisory_data_stale` (warning)
- `sca.advisory_detail_unavailable`, `sca.advisory_details_missing`,
  `sca.advisory_detail_limit`, `sca.advisory_detail_fetch_aborted` (warning)
- `sca.unsupported_range_type`, `sca.unparseable_range`,
  `sca.unparseable_version`, `sca.findings_limit` (warning)

SCA report metadata keys: `sca.advisory_source`, `sca.osv_base_url`,
`sca.offline`, `sca.fresh_hours`, `sca.cache_path`, `sca.cache_status`,
`sca.cache_updated_at`, `sca.cache_age_seconds`, `sca.cache_queries_stored`,
`sca.advisories_cached`, `sca.data_freshness` (`fresh`/`stale`/`incomplete`/
`unavailable`/`not_applicable`), `sca.queries_total`, `sca.queries_cache_hits`,
`sca.queries_from_network`, `sca.queries_failed`, `sca.queries_missing`,
`sca.queries_stale_cached`, `sca.network_query_calls`,
`sca.advisory_details_fetched`, `sca.advisory_details_failed`,
`sca.advisory_details_missing`, `sca.packages_inventoried`,
`sca.packages_resolved`, `sca.packages_queryable`,
`sca.packages_with_license`, `sca.packages_without_advisory_data`,
`sca.packages_unresolved`, `sca.packages_non_registry`,
`sca.packages_local_skipped`, `sca.manifests_parsed`, `sca.lockfiles_parsed`,
`sca.unsupported_files`, `sca.inventory_truncated`, `sca.advisories_evaluated`,
`sca.advisories_matched`, `sca.advisories_withdrawn`, `sca.findings`,
`sca.rule_set_version` and `limitations` (also copied into
`report.limitations`).

## SAST-engine diagnostic codes

- `sast.unsupported_source_files` (warning) — recognized source files use
  languages without implemented SAST rules; they were not analyzed and are
  counted in `sast.unsupported_source_files_skipped`.
- `sast.findings_limit` (warning) — SAST findings were capped at the engine
  maximum (10,000); additional matches were not reported and
  `sast.findings_truncated` is `true`.

The SAST engine has no `[sast]` configuration fields in this release; engines
are enabled/disabled only through `scan.disabled_engines`. SAST rules run on
Rust, JavaScript/TypeScript and Python source files from the snapshot with
language-aware comment/string masking; findings carry file, line, column and
redacted snippet evidence plus `language`, `cwe`, `detection` and
`rule_version` attributes. SAST report metadata keys: `sast.rules_evaluated`,
`sast.files_scanned`, `sast.files_rust`, `sast.files_javascript`,
`sast.files_typescript`, `sast.files_python`,
`sast.unsupported_source_files_skipped`, `sast.findings`,
`sast.findings_truncated`, `sast.rule_set_version` and `limitations` (also
copied into `report.limitations`).

## DAST-engine diagnostic codes

Diagnostic codes emitted by the passive web/API engine (`rss web-scan`,
rule catalogue in `docs/DAST_ENGINE.md`):

- `dast.invalid_target` (error) — the validated target has no hostname; no
  requests were issued.
- `dast.resolution_failed` (error) — the target hostname could not be
  resolved; no requests were issued.
- `dast.request_failed` (error) — the initial request did not complete
  (connection refused, timeout or TLS failure). The scan completes with
  errors; `dast.target_reachable` is `false`.
- `dast.hop_resolution_failed` (warning) — a redirect hop could not be
  resolved; the chain was truncated.
- `dast.hop_request_failed` (warning) — a redirect hop request did not
  complete; the chain was truncated.
- `dast.invalid_redirect` (warning) — a redirect location was empty,
  contained control characters or could not be joined; the chain was
  truncated.
- `dast.redirect_blocked_by_policy` (warning) — a redirect destination was
  rejected by the network safety policy (scheme, port or address class); the
  chain was truncated and the destination was never contacted.
- `dast.redirect_limit_reached` (warning) — the configured redirect limit was
  reached; the chain was truncated.
- `dast.tls_inspection_failed` (warning) — the certificate observation
  handshake did not complete; TLS-based findings for that endpoint are not
  reported. HTTP analysis is unaffected.

DAST report metadata keys: `dast.requests_issued`,
`dast.responses_inspected`, `dast.target_reachable`,
`dast.truncated_responses`, `dast.tls_observations` and `limitations` (also
copied into `report.limitations`). The `[dast]` configuration section is
documented in `docs/DAST_ENGINE.md`.

## Limitations and non-guarantees

- A successful `rss discover` only inventories metadata under configured limits.
  It is not a security scan and a clean discovery does not prove a repository is
  secure.
- Unsupported languages/formats and skipped entries disclose incomplete coverage
  but cannot enumerate files beyond a hard limit once discovery stops.
- The current traversal verifies canonical paths before opening files and skips
  symlinks, but does not use openat-style capability handles; a concurrent local
  filesystem race remains a hardening topic for Career 10.
- SCA coverage is limited to Cargo (crates.io) and npm manifests/lockfiles and
  OSV advisory data at scan time; unsupported ecosystems, unresolved lockfiles,
  stale/unavailable advisory data and non-evaluated range types are reported
  explicitly rather than treated as clean. See `docs/SCA_ENGINE.md`.
- SAST coverage is limited to the documented Rust, JavaScript/TypeScript and
  Python rules; the checks are deterministic line-oriented regular expressions
  with lightweight comment/string masking and perform no parsing, AST analysis,
  type inference or data-flow tracking, so obfuscated, split, aliased or
  multi-line constructs can be missed and benign use of flagged APIs can
  produce false positives. A clean scan does not prove an application is free
  of vulnerabilities. See `docs/SAST_RULES.md`.
- Automated dependency license classification/legal advice is not performed;
  license values from npm lockfiles are inventory metadata only.

## Text output summary

Text output includes: repository root, schema version, generation timestamp,
tool version, file counts by category, admitted bytes, skipped/excluded counts,
truncation flag, language counts, supported manifests/lockfiles, unsupported
entries with reasons, skipped entries (if any), diagnostics, limitations, and
with `--verbose`, metadata for every discovered file. It never prints contents.
