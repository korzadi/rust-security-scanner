# Career 8 completion report — Reporting and CI integration

## Scope completed

- New crate `crates/rss-report` with three export paths over the canonical
  redacted `ScanReport`:
  - JSON remains the canonical versioned document (unchanged schema).
  - SARIF 2.1.0 exporter: typed document model, `$schema` + `version`
    invariants, driver/rules derived from findings, severity→level mapping
    (critical/high→`error`, medium→`warning`, low/informational→`note`),
    stable `rssFindingId/v1` partial fingerprints, secret fingerprint
    propagation, percent-encoded URI references for paths/URLs and
    invocation status tied to the scan lifecycle.
  - HTML exporter: standalone document (no scripts, no external resources,
    no cookies), context-aware escaping of every dynamic value
    (`& < > " '`) plus control-character neutralization, summary/engines/
    findings/diagnostics/limitations sections.
- Finding filters compiled from `[policy]`: `fail_on` severity threshold,
  `min_confidence`, `ignore_rules`, `ignore_paths` (glob matching with
  documented `*`/`?` semantics), `only_categories`, `ignore_statuses`.
  Filters gate only the exit decision — reports always stay complete.
- CI exit policy wired into `rss scan` and `rss web-scan`: exit `1` when a
  filtered finding meets `fail_on`; operational failures keep exit `3`
  precedence; usage/config/authorization stays `2`.
- `--format sarif|html` added to both scan commands; `discover` rejects them
  with exit `2` (text/json only).
- CI examples and usage documentation for GitHub Actions (with SARIF upload),
  GitLab CI and generic pipelines.

## Files and modules changed

- Added: `crates/rss-report/{Cargo.toml, src/{lib,filter,html,policy,sarif}.rs}`.
- Modified: `Cargo.toml` (workspace member), `Cargo.lock`,
  `crates/rss-cli/{Cargo.toml, src/main.rs}` (formats, policy wiring),
  `crates/rss-cli/tests/{cli_reporting.rs (new), cli_sast.rs, cli_sca.rs,
  cli_scan.rs}` (content fixtures opt out of the CI policy explicitly).
- Docs: `docs/REPORTING.md` (new), `docs/CLI_CONTRACT.md` (formats, exit
  codes), `docs/README.md`, `docs/EXECUTION_REPORT.md`.

## Design decisions

- Filters gate only the exit decision; findings are never removed from
  reports (triage information is never hidden by configuration).
- Operational failures take precedence over policy failures: a scan that did
  not complete cleanly never reports exit `1`.
- SARIF rules are derived from the findings' metadata; no separate catalog
  export is needed and rule metadata stays consistent per report.
- HTML escaping is defense in depth: quotes are escaped even in element
  content so future template mistakes cannot create attribute injection.
- Existing CLI test fixtures opt out explicitly with `fail_on = "none"` so
  content-focused tests keep their historical exit 0; the new default-policy
  behavior has dedicated end-to-end tests.

## Tests executed (exact commands)

- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test --workspace --all-targets`
- `cargo install --path crates/rss-cli --root $TMPDIR/rss-cli-install8 --debug --offline`
- Installed CLI: `rss scan . --format sarif|html|json` against a fixture
  with a synthetic critical secret and `[policy] fail_on = "none"`.

## Test results

- Full workspace: 265 tests passed, 0 failed (233 prior + 32 new: 26
  rss-report unit tests, 6 CLI reporting end-to-end tests).
- fmt clean; clippy `-D warnings` clean.
- Installed CLI: SARIF output parses with `version 2.1.0`, 1 result,
  `RSS-SECRET-001` at level `error`; HTML renders the document header and
  contains the rule id; JSON unchanged; exit `0` under `fail_on = "none"`.
- End-to-end policy tests: critical finding + default policy → exit `1`;
  `fail_on = "none"` → exit `0`; `ignore_rules` → exit `0` with the finding
  still present; `discover --format sarif|html` → exit `2`.

## Security checks performed

- SARIF: hostile filenames percent-encoded into URI references; raw secret
  values asserted absent from serialized documents; partial fingerprints
  stable.
- HTML: hostile filenames, secret values, evidence snippets and metadata
  with markup/quotes asserted escaped or redacted; no raw `<script>` in any
  output; document contains no scripts or external resources.
- Exit policy: default threshold fails on high/critical only;
  `min_confidence` excludes low-confidence findings; ignored rules/paths and
  resolved/accepted statuses never fail the build; path globs cannot hide
  URL findings (no path).
- Redaction precedence verified end to end (orchestrator redacts before
  export; exporters add no raw values).

## Known limitations and unresolved defects

- SARIF rules are derived per report; `helpUri` uses the first finding
  reference. Location mapping for package findings without a manifest path
  omits the physical location (message text carries the coordinates).
- HTML is a static rendering; no interactive filtering (by design).
- `[policy].ignore_paths` globs are documented RSS semantics (`*` crosses
  separators); they are not gitignore-compatible.
- GitHub Actions example assumes `cargo install --locked --path .` from the
  repository; no binary release artifacts exist yet (Career 10).

## Documentation updated

- `docs/REPORTING.md` (new): formats, filters, exit policy, CI examples,
  validation summary.
- `docs/CLI_CONTRACT.md`: `--format` values for scan/web-scan, exit-code
  policy, discover format rejection.
- `docs/README.md` index; `docs/EXECUTION_REPORT.md` status.

## Commit identifier

- `ad28206` — feat: implement SARIF/HTML reporting, finding filters and CI
  exit policy (career 8)

## Acceptance gate

- Outputs validate against their formats: **passed** (SARIF structure,
  level mapping, JSON schema stability).
- HTML safely escapes untrusted content: **passed** (hostile paths, values,
  metadata, control characters).
- Reports redact secrets: **passed** (all three formats).
- CI exit behavior matches documentation: **passed** (end-to-end exit-code
  tests for 0/1/2/3 paths).

**Result: passed.**
