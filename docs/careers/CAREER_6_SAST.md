# Career 6 — Initial SAST Rules Completion Report

Date: 2026-12-19
Branch: `main`

## Scope completed

- Added `crates/rss-sast`, a workspace crate implementing
  `rss_core::Engine` for repository targets with engine name `sast`, rule
  version `1.0.0` and category `sast`.
- Implemented a deterministic, language-aware line lexer that masks comments
  to spaces while retaining string literals byte-for-byte, tracks normal/raw
  Rust strings, Rust block comments, JavaScript/TypeScript template literals
  and Python triple-quoted strings across line boundaries, and preserves byte
  offsets so findings map back to source locations.
- Added 12 documented rules (`RSS-SAST-001`…`012`) for:
  - Rust: shell process spawn, disabled TLS verification, weak MD5/SHA-1 use,
    unsafe block/function/impl/trait.
  - JavaScript/TypeScript: dynamic `eval`/`Function` execution, HTML sinks,
    disabled TLS verification, weak MD5/SHA-1 hash use.
  - Python: shell command execution, `eval`/`exec`, disabled TLS verification,
    unsafe pickle/cPickle/yaml deserialization.
- Every rule has stable metadata, CWE reference, severity and confidence
  separated, remediation text, positive and negative fixtures, and isolated
  unit tests.
- Added an independent fixture corpus:
  - 12 positive files, one per rule, with exact file/line/rule assertions.
  - 5 benign negative files covering Rust, JavaScript, TypeScript, Python and
    an unsupported Go source file.
- Added engine output controls and observability:
  - file/line/column locations, redacted and bounded snippets (160 chars),
    evidence attributes, CWE references, deterministic finding IDs.
  - 10,000-finding cap with `sast.findings_truncated` and
    `sast.findings_limit` diagnostic.
  - cancellation checkpoints at analysis, file and line boundaries.
  - unsupported source files are counted, reported with
    `sast.unsupported_source_files` and are never treated as covered.
  - metadata for rules evaluated, files scanned by language, unsupported
    files skipped, finding count/truncation and rule-set version.
- Wired `SastEngine` into `rss scan` alongside `secrets` and `sca`; CLI JSON
  and text output includes SAST findings, evidence, diagnostics, metadata and
  limitations. `scan.disabled_engines` remains supported.
- Documented the rule catalogue, design decision and limitations in
  `docs/SAST_RULES.md` and `docs/adr/0005-sast-rules.md`; updated
  `docs/CLI_CONTRACT.md`, `docs/README.md` and `CONTRIBUTING.md`.

## Files and modules changed

- `Cargo.toml`, `Cargo.lock` — added `crates/rss-sast` workspace member.
- `crates/rss-sast/Cargo.toml` (new)
- `crates/rss-sast/src/lib.rs` (new) — module exports and public API.
- `crates/rss-sast/src/lexer.rs` (new) — language-aware masking and state.
- `crates/rss-sast/src/rules.rs` (new) — 12 rule definitions, catalogue and
  compiled regexes.
- `crates/rss-sast/src/engine.rs` (new) — engine orchestration, suppression,
  limits, diagnostics, metadata and tests.
- `crates/rss-sast/tests/fixtures/positive/*` (new, 12 files)
- `crates/rss-sast/tests/fixtures/negative/*` (new, 5 files)
- `crates/rss-sast/tests/fixtures_eval.rs` (new) — independent evaluation.
- `crates/rss-cli/Cargo.toml`, `crates/rss-cli/src/main.rs` — wired SAST.
- `crates/rss-cli/tests/cli_sast.rs` (new) — CLI JSON/text/config tests.
- `crates/rss-cli/tests/cli_sca.rs` — updated engine list assertion.
- `docs/SAST_RULES.md` (new), `docs/adr/0005-sast-rules.md` (new),
  `docs/CLI_CONTRACT.md`, `docs/README.md`, `CONTRIBUTING.md`.

## Design decisions

- Use deterministic Rust `regex` rules with language-aware masking rather than
  invoking external analyzers or package managers; no project code is executed.
- Preserve string literals for literal-argument rules (shell names, hash
  names), but reject regex matches that start inside strings or comments.
- Use a direct `shell=True` signal for Python shell execution; this avoids
  import-alias false negatives and keeps the rule line-oriented.
- Restrict the `yaml.load` safe-loader suppression to the balanced argument
  list of that call so a loader name in a later call cannot suppress detection.
- Keep the initial scope honest and narrow: Rust, JavaScript/TypeScript and
  Python only; no claim of full parsing, AST analysis or taint tracking.

## Tests executed and results

Commands (2026-12-19, after implementation commit `d9c8b28` and audit fix
commit `8d5eaa2`):

```bash
CARGO_BUILD_JOBS=2 cargo fmt --all -- --check
CARGO_BUILD_JOBS=2 cargo clippy --workspace --all-targets -- -D warnings
CARGO_BUILD_JOBS=2 cargo test --workspace --all-targets
CARGO_BUILD_JOBS=2 cargo install --path crates/rss-cli --root /tmp/rss-cli-install2 --debug
/tmp/rss-cli-install2/bin/rss --version
/tmp/rss-cli-install2/bin/rss scan --help
```

Results:

- `cargo fmt --all -- --check` — passed.
- `cargo clippy --workspace --all-targets -- -D warnings` — passed, no warnings.
- `cargo test --workspace --all-targets` — passed: **175 tests, 0 failed**.
  - `rss-sast` unit tests: 17 passed.
  - `rss-sast` fixture evaluation tests: 3 passed.
  - `rss-cli` SAST tests: 4 passed.
  - All pre-existing core, discovery, secrets, SCA and CLI tests passed.
- Fixture evaluation output:
  - positive: expected=12 detected=12 true_positives=12 false_positives=0
    false_negatives=0 precision=1.000 recall=1.000.
  - negative: files_scanned=5 findings=0 false_positives=0
    false_positive_rate=0.000 unsupported_skipped=1.
- Development install succeeded (`rss 0.1.0`); `rss scan --help` showed the
  command and options.
- Installed-binary end-to-end checks:
  - `rss scan crates/rss-sast/tests/fixtures/positive --format json` exited 0,
    reported `completed`, 12 SAST findings (8 high, 2 medium, 2 low), metadata
    `sast.findings=12`, `sast.files_scanned=12`.
  - `rss scan crates/rss-sast/tests/fixtures/negative --format json` exited 0,
    reported `completed`, 0 findings, metadata `sast.files_scanned=4`,
    `sast.unsupported_source_files_skipped=1` and warning
    `sast.unsupported_source_files`.

## Security checks performed

- No project code, build script, package manager or external analyzer is
  executed; parsing and matching are deterministic in-process operations.
- Source files are treated as untrusted data; snippets are passed through
  central redaction, control characters are replaced, and snippets are
  truncated to 160 characters.
- Findings contain stable IDs, rule metadata, CWE references and file/line/
  column locations; raw source is not persisted beyond the redacted snippet.
- Finding cap, cancellation checkpoints, per-file and per-line checks are
  tested; unsupported source files are explicitly reported, never treated as
  clean.
- Language-aware masking prevents comments, strings, raw strings, template
  literals and Python docstrings from triggering rules.
- `scan.disabled_engines = ["sast"]` is tested and visibly skips the engine.

## Known limitations and unresolved defects

- Line-oriented regex rules do not perform AST parsing, type inference or
  taint/data-flow analysis; obfuscated, split or aliased constructs can still
  be missed, and benign use of flagged APIs can require triage.
- JavaScript regex literals, template interpolation, JSX expressions and
  Python f-string expressions are not fully parsed.
- Cross-line signatures are only matched when the relevant tokens share a
  scanned line; safe-loader suppression is bounded to a same-line balanced
  call.
- The synthetic fixture corpus is small and is not a real-world benchmark;
  precision/recall results apply only to those fixtures.
- The audit identified and tests now cover reviewed false positives for Rust
  multi-line strings, Python stand-alone `verify = False` assignments and
  TypeScript `dangerouslySetInnerHTML` type declarations; additional
  production-code tuning may still be useful in later hardening.

## Documentation updated

- `docs/SAST_RULES.md` (new)
- `docs/adr/0005-sast-rules.md` (new)
- `docs/CLI_CONTRACT.md`
- `docs/README.md`
- `CONTRIBUTING.md`
- `docs/careers/CAREER_0_BASELINE.md` (traceability and risk register)
- `docs/EXECUTION_REPORT.md` (career status and verification evidence)

## Commits

- Implementation and initial docs: `d9c8b28` — `Update project`.
- Documentation refinement: `733ec20` — `Update SAST rules documentation`.
- Audit fix: `8d5eaa2` — `fix: harden SAST line masking and Python detection
  after audit`.
- Completion report and status updates: this documentation commit.

## Acceptance gate: PASSED

- Every shipped rule has positive and negative tests (12/12 rules).
- Findings are traceable to file, line and column locations.
- Independent positive/negative fixture evaluation passes with 12/12 recall
  and 0 false positives on the benign corpus.
- Unsupported languages are explicitly reported and not claimed as covered.
