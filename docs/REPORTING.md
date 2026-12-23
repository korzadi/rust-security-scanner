# Reporting and CI integration

This document describes the report formats, finding filters, CI exit policy
and pipeline integrations shipped in Career 8. Commands not documented here
are not implemented; the command contract lives in `docs/CLI_CONTRACT.md`.

## Report formats

`rss scan` and `rss web-scan` accept `--format text|json|sarif|html`
(`rss discover` supports `text|json` only). All formats receive the same
centralized redaction pass before output: raw secret values never appear in
any report, and untrusted strings are escaped or encoded for their target
format.

- **JSON** (`--format json`): the canonical interchange format — the
  versioned `ScanReport` document (`schema_version` `1.0.0`) defined by the
  core model. Downstream systems should consume this format.
- **SARIF** (`--format sarif`): a SARIF 2.1.0 log for GitHub code scanning
  and compatible consumers. Severity maps to SARIF levels (`critical`/`high`
  → `error`, `medium` → `warning`, `low`/`informational` → `note`); every
  result carries a stable `rssFindingId/v1` partial fingerprint derived from
  the deterministic finding id, plus the secret fingerprint when present.
  File paths and URLs are percent-encoded into URI references, so hostile
  filenames cannot break the document. Invocation `executionSuccessful`
  reflects the scan status.
- **HTML** (`--format html`): a standalone, self-contained document with no
  scripts, external resources or interactivity. Every dynamic value —
  paths, titles, evidence, diagnostics, metadata — is HTML-escaped
  (`& < > " '` plus control-character neutralization), so repository content
  cannot inject markup. Includes summary counts, engine statuses, findings,
  diagnostics and the scan limitations.

Exporters never add redaction themselves; the orchestrator redacts before
export. Secret evidence is limited to truncated SHA-256 fingerprints by
construction.

## Finding filters and CI exit policy

The `[policy]` configuration section controls whether a scan fails CI:

```toml
[policy]
fail_on = "high"          # severity threshold: critical|high|medium|low|informational|none
min_confidence = "low"    # findings below this confidence never fail the build
ignore_rules = []         # rule ids excluded from the exit decision
ignore_paths = []         # glob patterns (* crosses separators, ? = one char) matched against finding paths
only_categories = []      # when non-empty, only these categories count
ignore_statuses = ["resolved"]  # workflow statuses excluded
```

Semantics:

- Filters apply **only to the exit decision**. Reports always contain every
  finding, so triage information is never hidden by configuration.
- The build fails with exit code `1` when at least one filtered finding is
  at or above `fail_on`.
- Operational problems take precedence: `completed_with_errors`, `failed`,
  `cancelled` and timed-out scans keep exit `3`; a policy failure is only
  reported when the scan itself completed successfully.
- `rss discover` never applies the policy.

## GitHub Actions

```yaml
name: RSS security scan
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  rss:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Install Rust Security Scanner
        run: cargo install --locked --path .
      - name: Scan
        run: |
          rss scan . --format sarif --progress > rss-results.sarif
      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: rss-results.sarif
```

The scan step exits `1` when findings meet `[policy].fail_on`, failing the
job before the upload step; adjust `fail_on` or add `continue-on-error:
true` to upload findings without failing.

## GitLab CI

```yaml
rss_scan:
  stage: test
  image: rust:latest
  script:
    - cargo install --locked --path .
    - rss scan . --format json --progress > rss-report.json
  artifacts:
    paths: [rss-report.json]
    when: always
```

The job fails when the exit code is `1` (policy) or `3` (scan error); set
`allow_failure: true` to record findings without failing the pipeline.

## Generic pipelines

Any CI system can rely on the stable exit codes:

| Code | Meaning |
| --- | --- |
| `0` | Scan completed; no findings met the failure policy. |
| `1` | Scan completed but findings met `[policy].fail_on`. |
| `2` | Usage/configuration/authorization error; nothing ran. |
| `3` | Scan did not complete cleanly (engine errors, timeout, cancellation). |
| `4` | Reserved. |

## Validation

The report suite is covered by automated tests: SARIF structure and level
mapping, hostile-filename URI escaping, HTML escaping of malicious paths and
values, JSON redaction, filter and policy evaluation, and end-to-end exit
codes (`rss-report` unit tests, `crates/rss-cli/tests/cli_reporting.rs`).
