# Career 3 — CLI and Local Repository Discovery Completion Report

## Scope completed

- Added bounded, deterministic, symlink-safe repository discovery in
  `rss-core` (`discovery.rs`), returning an enriched `RepositorySnapshot`:
  - canonical root validation (existence, directory, readable/traversable
    permission bits);
  - regular-file-only reads; symlinks and special files never opened/followed;
  - canonical path verification against the canonical root before opens;
  - bounded reads and post-read rechecks for file growth, `max_files`,
    `max_file_size_bytes`, `max_total_bytes`, `max_depth`, `timeout_seconds`;
  - internal directory and entry guards to bound traversal input;
  - configurable directory exclusions and segment-aware glob exclusions;
  - deterministic ordering and classification of supported source, manifests,
    supported lockfiles, other text, and explicitly unsupported
    languages/manifests/lockfiles;
  - cooperative cancellation via `CancellationToken`.
- Added versioned, redacted `DiscoveryReport` and summary/file/unsupported
  structures (`schema_version` `1.0.0`), with metadata only (no file contents),
  explicit limitations and structured diagnostics.
- Added `rss discover [PATH] [--format text|json] [--config PATH] [--progress]
  [--verbose]` CLI command:
  - text and JSON output;
  - progress on stderr when requested;
  - terminal control-character escaping for untrusted names/messages;
  - centralized redaction for all paths, reports, diagnostics and errors.
- Documented the stable command/output/exit-code/discovery-safety contract in
  `docs/CLI_CONTRACT.md`, decision rationale in
  `docs/adr/0002-repository-discovery.md`, and development install instructions
  in `CONTRIBUTING.md`.
- Verified development install with `cargo install --path crates/rss-cli --root
  /tmp/rss-cli-install --debug` (installed `rss` reports `rss 0.1.0` and
  `rss discover --help`).

## Files changed

- `crates/rss-core/src/discovery.rs` (new)
- `crates/rss-core/src/repository.rs` (classification metadata, skipped entries,
  exclusion counts)
- `crates/rss-core/src/lib.rs` (exports)
- `crates/rss-cli/src/main.rs` (`discover` command, text/JSON output, safe text)
- `crates/rss-cli/tests/cli_discover.rs` (new)
- `crates/rss-cli/tests/cli_basics.rs` (help includes `discover`)
- `docs/CLI_CONTRACT.md` (new)
- `docs/adr/0002-repository-discovery.md` (new)
- `docs/README.md`, `CONTRIBUTING.md`

## Design decisions

- No new crates were added; traversal, bounded reading, glob translation and
  safe output use standard library plus existing dependencies.
- Supported source baseline: Rust (`.rs`), JavaScript/TypeScript
  (`.js/.jsx/.mjs/.cjs/.ts/.tsx`), Python (`.py`). Supported metadata baseline:
  Cargo (`Cargo.toml`, `Cargo.lock`) and npm (`package.json`,
  `package-lock.json`, `npm-shrinkwrap.json`).
- Recognized unsupported source languages and metadata formats are listed in
  `unsupported` with explicit reasons and summarized in a warning diagnostic,
  rather than silently ignored or treated as clean. Binary/non-UTF-8 files are
  skipped with reason `binary` and counted.
- Excluded directories and files are counted in the summary. Directory names
  without `/` match any basename; patterns with `/` match relative prefixes.
  Globs are relative-path anchored; `*`/`?` do not cross `/`; `**` crosses
  directories and `**/` also matches root-level files.
- On Unix, permission-bit checks reject unreadable roots and skip unreadable
  children with error diagnostics even when running elevated as root. Details
  and known limitations are in ADR-0002.

## Tests executed and results

Commands (2026-12-18):

```bash
cargo fmt --all -- --check
CARGO_BUILD_JOBS=2 cargo clippy --workspace --all-targets -- -D warnings
CARGO_BUILD_JOBS=2 cargo test --workspace --all-targets
CARGO_BUILD_JOBS=2 cargo install --path crates/rss-cli --root /tmp/rss-cli-install --debug
```

Results:

- `cargo fmt --all -- --check` — passed.
- `cargo clippy --workspace --all-targets -- -D warnings` — passed, no warnings.
- Tests — passed: 87 total, 0 failed:
  - `rss-core` unit tests: 71 passed. Added discovery tests cover clean temp
    repositories and deterministic reruns; language/manifest/lockfile/other/
    unsupported classification and report redaction; excluded directories/globs;
    `max_files`, `max_file_size_bytes`, `max_total_bytes`, `max_depth`;
    unreadable permissions and special socket files; unreadable root rejection;
    pre-cancelled cancellation and invalid config/path errors; symlink file and
    directory escape skipped without reading outside data; entry guard bound;
    secret-like filename redaction; glob semantics; schema roundtrip.
  - `rss-core` schema compatibility tests: 3 passed.
  - `rss-cli` basics integration tests: 7 passed (help now includes `discover`).
  - `rss-cli` discovery integration tests: 6 passed covering JSON end-to-end
    fixture output, text/progress/verbose redaction and control-character
    escaping, symlink escape protection, truncation flags, exit code `2`
    failures (missing path, file target, traversal config, invalid format), and
    unreadable root rejection.
- Development install — succeeded; `/tmp/rss-cli-install/bin/rss --version`
  printed `rss 0.1.0`; `rss discover --help` printed options.

## Security checks performed

- Hostile fixture tests verify symlinks to outside files/directories are never
  followed and their contents do not appear in output.
- Root and child permission-bit validation tests run deterministically even as
  elevated UID; path traversal in `scan.exclude_directories` is rejected by
  configuration validation.
- Discovery JSON/text/progress output contains no file contents and passes paths,
  diagnostics and reasons through the central redactor; a synthetic AWS key in a
  file name is redacted in JSON and text output.
- Terminal text output escapes ANSI/control characters from file names.
- Resource limits and internal entry guards are tested and reflected in
  `truncated`, `skipped` and diagnostics.

## Known limitations

- No detection engines yet; discovery is metadata-only inventory and explicitly
  states that a clean discovery does not prove security (Careers 4–7 add
  analysis).
- Canonical-path checks and no-follow metadata checks protect against static
  symlink escapes; openat-style capability handles to fully close concurrent
  filesystem race windows remain a Career 10 hardening topic (ADR-0002).
- `generated_at` timestamps and canonical absolute root paths are intentionally
  present in reports; deterministic tests compare structural/summary content
  rather than timestamps.

## Acceptance gate: PASSED

- CLI can inspect a fixture repository end to end (text and JSON tests).
- Path traversal and symlink tests pass.
- Unsupported files/languages and skipped entries are reported honestly with
  limitations and diagnostics.
- Exit codes are stable and documented in `docs/CLI_CONTRACT.md`; invalid usage
  returns `2`, timeout/cancellation returns `3`, success returns `0`.

## Commit

- Implementation and command contract: `f28b338` — `feat: implement bounded symlink-safe repository discovery and rss discover CLI (career 3)`
