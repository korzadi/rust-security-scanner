# Career 4 — Secret Detection Engine Completion Report

Date: 2026-12-18
Branch: `main`

## Scope completed

- Added `crates/rss-secrets`, a real workspace crate implementing
  `rss_core::Engine` for repository targets with engine name `secrets` and rule
  set version `1.0.0`:
  - 12 documented deterministic rules (`RSS-SECRET-001`…`012`) covering AWS
    access key ids, GitHub classic/PAT tokens, GitLab tokens, Slack tokens,
    Stripe live keys, Google API keys, JWTs, PEM private-key headers, bearer
    tokens, generic secret assignments and an optional high-entropy string
    heuristic.
  - Stable rule metadata (`RuleMetadata`/`RuleCatalog`) with separate severity
    and confidence, remediation, tags and rule version.
  - Line-oriented Rust `regex` matching with deterministic overlap precedence
    (provider pattern > generic assignment > entropy) and line/column locations.
  - Optional entropy heuristic guarded by `secrets.entropy_enabled`,
    `secrets.entropy_threshold` (default 4.5, validated 3.0–8.0) and
    `secrets.entropy_min_length` (default 20, validated 8–1024), with mixed
    character-class, distinct-character, ASCII/token, upper-length and
    placeholder bounds; manifests and lockfiles are excluded.
  - Config-driven rule exclusions (`secrets.exclusions`) and path globs
    (`secrets.exclude_paths`) with structured warning/info diagnostics; unknown
    exclusion values are redacted before appearing in messages; active
    exclusions/path skips are visible in report diagnostics.
  - Cooperative cancellation checkpoints per file and per line.
  - Fingerprint-only evidence: findings store redacted summary text, location,
    rule metadata and truncated SHA-256 fingerprint; raw matched values are
    never included in findings, metadata, diagnostics or reports.
- Wired `rss scan [PATH] [--format text|json] [--config PATH] [--progress]`:
  - repository discovery → `ScanOrchestrator` with `SecretsEngine` → redacted
    versioned `ScanReport`;
  - JSON and text output, progress on stderr, Ctrl-C cancellation, control
    character escaping for text fields, stable exit codes (`0` completed, `3`
    scan error/cancelled/timed out/completed-with-errors, `2` usage/config/path
    errors);
  - no raw synthetic secret values in output on positive fixtures (tested).
- Added positive corpus fixtures (one file per rule), benign negative corpus
  fixtures (8 admitted Rust/TypeScript/Python/Markdown/env/Cargo/npm files),
  per-rule isolated positive/negative unit tests, entropy threshold tests,
  exclusion diagnostics tests, cancellation tests, orchestration end-to-end
  fixture tests and `rss scan` CLI integration tests.
- Documented the rule catalogue, entropy thresholds, exclusion semantics,
  evaluation results and false-positive/false-negative limitations in
  `docs/SECRET_RULES.md`; recorded design decisions in
  `docs/adr/0003-secret-detection.md`; updated `docs/CLI_CONTRACT.md`,
  `docs/README.md` and `CONTRIBUTING.md`.

## Files and modules changed

- `Cargo.toml`, `Cargo.lock` — added `crates/rss-secrets` workspace member and
  its existing workspace dependencies (`regex`, `serde`, `sha2`, `hex`,
  `async-trait`, dev `tempfile`/`tokio`/`serde_json`).
- `crates/rss-secrets/Cargo.toml` (new)
- `crates/rss-secrets/src/lib.rs` (new)
- `crates/rss-secrets/src/rules.rs` (new) — metadata, 12 rule definitions,
  compiled rules/catalogue, rule unit tests.
- `crates/rss-secrets/src/engine.rs` (new) — engine implementation, candidate
  collection, overlap resolution, placeholder/expression filters, entropy
  heuristic, exclusions, diagnostics, metadata, tests.
- `crates/rss-secrets/tests/fixtures/positive/*` (new, 12 files)
- `crates/rss-secrets/tests/fixtures/negative/*` (new, 8 files)
- `crates/rss-secrets/tests/fixtures_eval.rs` (new) — positive/negative corpus
  evaluation, redaction assertions, exclusion/end-to-end tests.
- `crates/rss-cli/Cargo.toml`, `crates/rss-cli/src/main.rs` — `scan` command,
  output rendering, signal cancellation.
- `crates/rss-cli/tests/cli_scan.rs` (new) — scan JSON/text/progress,
  exclusions, clean fixture, invalid path/config, terminal escaping tests.
- `docs/SECRET_RULES.md` (new), `docs/adr/0003-secret-detection.md` (new),
  `docs/CLI_CONTRACT.md`, `docs/README.md`, `CONTRIBUTING.md`.

## Design decisions

- Native documented regex rules shipped in `rss-secrets` (no external scanner
  dependency); decision and rejected alternatives recorded in ADR-0003.
- One finding per overlapping span using explicit matcher priority.
- Raw values are matched transiently in memory only and converted immediately
  to truncated SHA-256 fingerprints; the central `Redactor` is applied again to
  the final report and CLI text.
- Generic assignment and entropy rules are intentionally medium confidence;
  provider-specific patterns are high confidence and provider-format critical
  rules are critical severity. Severity and confidence remain separate.
- Entropy heuristic skips manifests/lockfiles to avoid package integrity
  hashes, requires quoted mixed-class ASCII token-like literals and bounds
  candidate length to 4096 characters.
- `rss scan` currently always runs the secrets engine unless disabled by
  `scan.disabled_engines`; findings do not alter the exit code in this release
  (CI fail-on policy is Career 8).

## Tests executed and results

Commands (2026-12-18):

```bash
cargo fmt --all -- --check
CARGO_BUILD_JOBS=2 cargo clippy --workspace --all-targets -- -D warnings
CARGO_BUILD_JOBS=2 cargo test --workspace --all-targets
CARGO_BUILD_JOBS=2 cargo install --path crates/rss-cli --root /tmp/rss-cli-install --debug
/tmp/rss-cli-install/bin/rss --version
/tmp/rss-cli-install/bin/rss scan --help
```

Results:

- `cargo fmt --all -- --check` — passed.
- `cargo clippy --workspace --all-targets -- -D warnings` — passed, no warnings.
- `cargo test --workspace --all-targets` — passed: 110 tests, 0 failed:
  - `rss-core` unit tests: 71 passed.
  - `rss-core` schema compatibility tests: 3 passed.
  - `rss-secrets` unit tests: 13 passed (catalogue validation, per-rule
    isolated positive/negative fixtures, metadata stability, overlap
    precedence, placeholder filters, entropy thresholds and manifest/lockfile
    skip, raw-secret absence from finding JSON, deterministic IDs/order,
    cancellation, exclusions/diagnostics, repository applicability/error).
  - `rss-secrets` fixture evaluation integration tests: 4 passed, printing:
    - `secret-eval positive: expected=12 detected=12 true_positives=12 false_positives=0 false_negatives=0 precision=1.000 recall=1.000`
    - `secret-eval negative: files_scanned=8 findings=0 false_positives=0 false_positive_rate=0.000`
  - `rss-cli` basics: 7 passed; discovery: 6 passed; scan: 6 passed.
- Development install — succeeded; `rss --version` printed `rss 0.1.0`;
  `rss scan --help` showed the new command/options.
- Installed-binary end-to-end scan of the positive fixture with
  `--format json --progress` exited `0`, reported `completed`, 12 findings from
  engine `secrets`, and a Python assertion confirmed none of the 8 spot-checked
  synthetic secret values appeared in stdout JSON or stderr progress.

## Security checks performed

- Per-rule positive/negative tests and hostile lookalike fixtures (short tokens,
  placeholders, environment references, public/certificate headers, URLs,
  lowercase hex digests, repeated strings) pass.
- Serialization tests assert synthetic raw secrets never appear in finding
  JSON or full report JSON; CLI tests assert they never appear in stdout or
  stderr (including progress); secret-like values accidentally present in an
  unknown exclusion config are redacted in diagnostics, and a synthetic secret
  in a hostile filename is escaped/redacted in terminal text output.
- Finding JSON contains fingerprints (`sha256:...`) and withheld-value summaries
  instead of matched text.
- Resource bounds/cancellation: discovery limits + orchestrator timeout/cancel
  wrapping remain active; engine checks cancellation per file/line; test with
  pre-cancelled context returns `Cancelled`.
- No new external network access or unsafe code; new crate reuses workspace
  dependencies already present in the lockfile.
- Dependency additions: no new third-party crates beyond those already in the
  workspace dependency graph (`regex`, `serde`, `sha2`, `hex`, `async-trait`,
  dev `tokio`, `tempfile`, `serde_json`). Full dependency/license audit remains
  Career 10 (`REQ-HARD-1`, open decision D-1).

## Known limitations and unresolved defects

- False-positive/false-negative limitations are documented in
  `docs/SECRET_RULES.md`: shape-only matching without liveness validation;
  test/documentation literals can match medium-confidence rules; JWT/Bearer and
  generic assignment/entropy rules are medium confidence; no detection of
  split/encoded/obfuscated/multi-line secrets beyond PEM headers; no git
  history, archive, binary or cloud secret-store inspection.
- The synthetic evaluation corpus (12 positive / 8 negative files) is small and
  not representative of real-world repositories; measured 100% precision/recall
  applies only to those fixtures.
- No per-file list of paths excluded by `secrets.exclude_paths` (count +
  warning only); no inline suppression comments.
- `rss scan` currently has only the secrets engine; SCA/SAST/DAST engines,
  policy-based CI exit code `1`, SARIF/HTML outputs, and filtering are later
  careers (5–8).
- No open defects found within the implemented Career 4 scope.

## Documentation updated

- `docs/SECRET_RULES.md` (new)
- `docs/adr/0003-secret-detection.md` (new)
- `docs/CLI_CONTRACT.md` (`rss scan`, diagnostics, report fields, exit codes)
- `docs/README.md`, `CONTRIBUTING.md`
- `docs/EXECUTION_REPORT.md`, `docs/careers/CAREER_0_BASELINE.md` (traceability)

## Commit

- Implementation, tests and docs: `f7801ea` —
  `feat: implement deterministic secret detection engine and rss scan CLI (career 4)`
- This completion report and status updates are committed separately.

## Acceptance gate: PASSED

- Every released rule has positive and negative tests (12/12 rules, isolated
  unit tests plus corpus fixtures).
- Synthetic secrets never appear in raw form in terminal output, logs, or
  reports (unit serialization + CLI stdout/stderr + installed-binary checks).
- False-positive limitations are documented, and a representative synthetic
  evaluation fixture set was measured (12/12 recall, 0 false positives on 8
  benign files).
