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

## Stable exit codes

| Code | Name | Meaning for RSS |
| --- | --- | --- |
| `0` | success | Requested operation completed. For `discover`, inspect diagnostics/truncation for coverage limits. |
| `1` | policy failure | Reserved for scans where findings meet the configured failure policy (Career 8). |
| `2` | usage/config error | Invalid command line, configuration, target path, unsafe path or authorization denial. Nothing was scanned. |
| `3` | scan error | Scan/discovery failed operationally, timed out, was cancelled, or completed with operational errors requiring non-zero execution status. |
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

## Limitations and non-guarantees

- A successful `rss discover` only inventories metadata under configured limits.
  It is not a security scan and a clean discovery does not prove a repository is
  secure.
- Unsupported languages/formats and skipped entries disclose incomplete coverage
  but cannot enumerate files beyond a hard limit once discovery stops.
- The current traversal verifies canonical paths before opening files and skips
  symlinks, but does not use openat-style capability handles; a concurrent local
  filesystem race remains a hardening topic for Career 10.

## Text output summary

Text output includes: repository root, schema version, generation timestamp,
tool version, file counts by category, admitted bytes, skipped/excluded counts,
truncation flag, language counts, supported manifests/lockfiles, unsupported
entries with reasons, skipped entries (if any), diagnostics, limitations, and
with `--verbose`, metadata for every discovered file. It never prints contents.
