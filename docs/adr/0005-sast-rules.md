# ADR 0005 — Deterministic Language-Aware SAST Rule Engine

- Status: Accepted
- Date: 2026-12-19
- Career: 6
- Rule version: `1.0.0` (rule set version `2026.12.1`)

## Context

Career 6 requires a static application security testing (SAST) engine with
documented rules for repository source files. The engine must normalize
findings to the shared `rss-core` model, respect the security model (no
execution of project code, bounded reads, redacted output, cooperative
cancellation), and be measured with positive/negative fixtures so recall and
false-positive claims are testable. Discovery already classifies Rust,
JavaScript, TypeScript and Python as supported source languages; other
recognized source languages are classified `unsupported_source` and must not
be silently treated as clean.

## Decision

1. **New crate `crates/rss-sast`** implements `rss_core::Engine` for
   repository targets with engine name `sast`. It depends on `rss-core`,
   `regex` and `async-trait` (no network, no unsafe, no external analyzers).
   `rss scan` wires it after `secrets` and `sca`, subject to
   `scan.disabled_engines`.
2. **Twelve deterministic, line-oriented rules** (`RSS-SAST-001`…`012`) cover
   Rust (shell spawn, disabled TLS verification, MD5/SHA-1, `unsafe` review),
   JavaScript/TypeScript (eval/`Function`, DOM HTML sinks, disabled TLS
   validation, weak hashes) and Python (shell execution, eval/exec, disabled
   verification, unsafe deserialization). Every rule carries stable metadata,
   explicit supported languages, a CWE reference
   (`https://cwe.mitre.org/data/definitions/<number>.html`) and tags. The full
   catalogue, per-rule behavior and remediation live in `docs/SAST_RULES.md`.
3. **Language-aware masking before matching.** A stateful line lexer
   (`lexer.rs`) marks comments and string literals per language (Rust block
   comments nest and raw strings carry across lines; JS template literals,
   Python triple-quoted strings and `#` comments are tracked) while preserving
   byte offsets. Rules match against the masked line and accept a candidate
   only when the match starts in code. This makes comments and string literals
   structurally unable to trigger findings without banning literal-argument
   rules (shell names, hash names). A `NotMember` start guard rejects matches
   preceded by identifier/member characters for `eval`/`exec`-style rules.
4. **Documented contextual suppressions**, not generic whitelists: Python
   `subprocess.*` calls only match when the balanced argument list contains
   `shell=True` in code, and `yaml.load(` is suppressed when an explicit safe
   loader appears in code on the same line. Both operate on masked text, so
   literal strings cannot satisfy the suppression.
5. **Bounded output.** A run emits at most 10,000 findings
   (`MAX_SAST_FINDINGS`); reaching the cap stops matching, sets
   `sast.findings_truncated` and emits warning `sast.findings_limit`.
   Snippets are redacted by the central `Redactor`, control characters are
   sanitized and truncated at 160 characters. Findings carry file, line and
   column evidence plus `language`, `cwe`, `detection` and `rule_version`
   evidence attributes.
6. **Cancellation checkpoints** run before analysis, per file and per source
   line through `ScanContext::checkpoint`, so Ctrl-C yields
   `RssError::Cancelled` (exit `3`) promptly without racing file state.
7. **Unsupported-language visibility.** Recognized source files in languages
   without implemented rules are counted (`sast.unsupported_source_files_skipped`)
   and reported with warning diagnostic `sast.unsupported_source_files`; they
   are never silently treated as clean.
8. **Fixture-measured evaluation.** Positive (12 files, one per rule) and
   negative (benign Rust/JS/TS/Python plus one unsupported Go file) corpora
   run end-to-end through discovery and the orchestrator, asserting exact
   (file, line, rule) tuples: 12/12 recall, 0 false positives, 0 findings on
   the negative corpus with the unsupported file skipped.

## Alternatives considered

- **AST parsers / full syntactic analysis** (e.g. `syn`, tree-sitter,
  language-specific parsers): precise, but they require per-language parsing
  dependencies, version churn across three language families, and substantially
  larger dependency and supply-chain surface for a first SAST career. Rejected
  for the initial rule set; deterministic masked-line regex with documented
  same-line context checks gives auditable behavior and linear-time matching.
  Revisit if rule complexity demands it.
- **External analyzers** (Clippy/ESLint/Semgrep-style tools as child
  processes): violates the project constraint that RSS never executes project
  code, build scripts or external tools, and would couple findings to
  third-party rule licensing and supply chain. Rejected.
- **Taint/data-flow tracking**: requires interprocedural analysis far beyond
  the line-oriented scope of Career 6 and cannot be done soundly with regex.
  Findings instead require manual data-flow confirmation, stated in report
  limitations.
- **Suppression via blanket excludes of common APIs** (e.g. never flag
  `subprocess.*`): would remove real coverage; targeted same-line context
  checks keep the rules actionable without generic whitelists.

## Consequences and limitations

- Coverage is exactly the documented 12 rules for Rust, JavaScript/TypeScript
  and Python; unsupported source files are reported and not analyzed.
- Line-oriented matching cannot see multi-line signatures: a safe loader on a
  different line than `yaml.load(` still flags, and constructs split across
  lines (or hidden by unparseable syntax such as template interpolation,
  JSX expressions or f-strings) can be missed.
- The engine performs no parsing, type inference or taint tracking; benign use
  of flagged APIs (e.g. every `unsafe` block, `eval` on trusted data) produces
  findings that require triage and possible policy suppression.
- The finding cap trades completeness for bounded latency/output on hostile or
  pathological repositories; truncation is always visible in metadata and
  diagnostics.
- Small synthetic corpora demonstrate behavior on known lookalikes; they are
  not a real-world benchmark, and precision on production codebases is
  unmeasured.
- Policy-based exit code `1`, SARIF/HTML reporting and DAST remain later
  careers per the roadmap.
