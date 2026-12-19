# Career 5 — Dependency Analysis (SCA) Completion Report

Date: 2026-12-18
Branch: `main`

## Scope completed

- Added `crates/rss-sca`, a workspace crate implementing `rss_core::Engine`
  for repository targets with engine name `sca`, rule set version `1.0.0` and
  high-confidence findings in category `sca`.
- Implemented safe, non-executing dependency inventory for the documented
  initial ecosystems:
  - Cargo/crates.io: `Cargo.toml` (`dependencies`, `dev-dependencies`,
    `build-dependencies`, target-specific sections, `package` rename
    overrides) and `Cargo.lock` (`[[package]]` TOML table format). Registry
    packages are queryable and marked direct/transitive from manifest names;
    workspace/path packages are counted as local skips; git/path/alternate
    registry sources are preserved as non-registry inventory and not queried.
  - npm: `package.json` (`dependencies`, `devDependencies`,
    `optionalDependencies`), `package-lock.json` / `npm-shrinkwrap.json`
    lockfileVersion 1–3 (`packages` map v2/v3 and nested `dependencies` v1)
    with direct/transitive classification, workspace/link skips, non-registry
    `resolved` detection and bounded npm `license` metadata extraction.
  - Strict validation of package names/versions/requirements, 20,000-package
    inventory cap, npm depth cap 64, 500-diagnostic cap, error diagnostics for
    malformed manifests/lockfiles, warnings for missing lockfiles/manifests,
    duplicate lockfiles and invalid entries.
  - Unsupported ecosystems/lockfiles (Go, Maven, Gradle, RubyGems, Composer,
    pip/Poetry, Yarn, pnpm, bun, etc.) emit `sca.unsupported_ecosystem`
    warnings and are counted; nothing is silently treated as clean.
- Implemented OSV-backed vulnerability data source:
  - Bounded `OsvClient` using `reqwest` with rustls, no default features,
    redirects disabled, total/connect timeouts, streaming 8 MiB response cap,
    `RustSecurityScanner/<version>` user agent and generic error messages with
    no URLs or response bodies.
  - `POST /v1/querybatch` chunked at 500 queries, response count validation,
    validated advisory IDs/timestamps, pagination token validation and
    following with a 20-round cap and 1,000-ID per-query cap.
  - `GET /v1/vulns/{id}` detail lookups with identifier validation and
    response-id match checks; network awaits are wrapped in
    `await_bounded` honoring scan cancellation/deadline.
- Implemented a persistent local advisory cache (`schema_version` `"1.0.0"`):
  - Bound to configured OSV source URL, default path via
    `rss_core::paths::default_advisory_cache_path()` or `sca.cache_path`,
    64 MiB cap, unique create-new temporary file + sync + atomic rename.
  - Load statuses `missing`, `loaded`, `invalid`, `oversized`, `unreadable`,
    `source_mismatch`; unusable caches are reported (`sca.cache_unusable`) and
    never silently trusted (invalid/unreadable rewritable; oversized/source
    mismatch non-writable).
  - Freshness window `sca.fresh_hours` (1–720, default 24) with bounded
    future-clock skew; fresh cache reuse without network, stale refresh,
    detail re-fetch on changed `modified` timestamps, offline mode with zero
    network calls, stale/missing/coverage diagnostics and fallback to stale
    cache on source failure.
- Implemented deterministic advisory matching and remediation:
  - Native strict SemVer parsing/ordering + OSV `SEMVER` ranges
    (`introduced`, `fixed`, `last_affected`, `limit`, `0` => `0.0.0`) and
    explicit `affected[].versions` lists.
  - Exact ecosystem + package-name identity; withdrawn advisories skipped;
    unsupported range types (`GIT`, etc.), unparseable ranges and non-strict
    versions reported explicitly.
  - Severity lookup from affected-entry `database_specific` /
    `ecosystem_specific`, then advisory-level `database_specific`, else
    default `medium`; source recorded in evidence; five severity-bucket rules
    `RSS-SCA-001`…`005`.
  - Findings include package location, advisory id/source/URL, affected range
    descriptions, fixed versions, lowest fixed remediation version, aliases,
    timestamps, directness, source path, data freshness, severity source,
    license status and sanitized/redacted advisory summary/references;
    remediation text covers upgrade + lockfile regeneration + rescan or
    mitigation when no fixed version exists.
  - Advisory text/references are bounded, sanitized (HTTP/HTTPS only, no
    embedded credentials, control characters rejected/stripped) and treated
    as untrusted data; synthetic prompt-injection and secret text in advisory
    data does not alter findings or leak raw values.
  - Matched advisory identifiers populate `Dependency.advisory_ids`.
- Extended `rss scan` to run `secrets` and `sca` engines together and print
  dependency inventory in text output (including license metadata when
  present); report metadata exposes OSV source, cache status/age, query/detail
  counts, inventory counts, freshness, rule-set version and SCA limitations.
- Added unit/integration/CLI tests and documentation:
  - `crates/rss-sca` unit tests (inventory, SemVer/ranges, advisory matching,
    rules, cache, bounded client mock-server tests).
  - `crates/rss-sca/tests/sca_engine.rs` mock-OSV end-to-end engine fixtures:
    vulnerable Cargo+npm inventory/findings/cache persistence; non-vulnerable
    fixed/withdrawn fixtures; stale/offline/missing/corrupt cache behavior;
    source-failure fallback; unsupported/malformed/missing-lockfile
    diagnostics; adversarial advisory text redaction/prompt-injection
    resistance; cancellation.
  - `crates/rss-cli/tests/cli_sca.rs`: CLI JSON/text finding/inventory/cache
    reuse, unsupported ecosystem warnings, malformed manifest exit `3`,
    offline missing-cache diagnostics, unresolved manifest dependency.
  - `docs/SCA_ENGINE.md`, `docs/adr/0004-dependency-analysis.md`,
    `docs/CLI_CONTRACT.md`, `docs/README.md`, `CONTRIBUTING.md`.

## Files and modules changed

- `Cargo.toml`, `Cargo.lock` — added `crates/rss-sca` workspace member and
  `reqwest` workspace dependency (rustls, json, stream; default features off).
- `crates/rss-sca/Cargo.toml` (new)
- `crates/rss-sca/src/lib.rs` (new) — module exports and `ScaEngine`.
- `crates/rss-sca/src/engine.rs` (new) — engine orchestration, cache/network
  flow, matching, evidence/report construction, diagnostics, metadata,
  limitations, tests.
- `crates/rss-sca/src/inventory.rs` (new) — safe Cargo/npm manifest and
  lockfile parsing, direct/transitive inventory, license metadata, limits and
  tests.
- `crates/rss-sca/src/advisory.rs` (new) — tolerant OSV structures,
  evaluation, severity/remediation/reference sanitization, tests.
- `crates/rss-sca/src/client.rs` (new) — bounded OSV HTTP client, pagination,
  validation and mock TCP server tests.
- `crates/rss-sca/src/cache.rs` (new) — cache schema, load/save atomicity,
  freshness helpers and tests.
- `crates/rss-sca/src/version.rs` (new) — strict SemVer and OSV SEMVER range
  evaluation with tests.
- `crates/rss-sca/src/rules.rs` (new) — five SCA rule metadata definitions and
  catalogue tests.
- `crates/rss-sca/tests/sca_engine.rs` (new) — mock-OSV engine integration
  fixtures.
- `crates/rss-cli/Cargo.toml`, `crates/rss-cli/src/main.rs` — wire
  `ScaEngine`, dependency inventory text rendering.
- `crates/rss-cli/tests/cli_sca.rs` (new) — CLI SCA integration tests.
- `docs/SCA_ENGINE.md` (new), `docs/adr/0004-dependency-analysis.md` (new),
  `docs/CLI_CONTRACT.md`, `docs/README.md`, `CONTRIBUTING.md`.

## Design decisions

- Use the documented OSV API for both supported ecosystems instead of
  bundling/shelling out to ecosystem-specific scanners; rationale and
  alternatives are recorded in ADR-0004.
- Parse manifests/lockfiles with non-executing TOML/JSON deserialization only;
  never run Cargo/npm/package scripts/build tooling during scans.
- Keep manifest-only dependency entries unresolved and unqueryable rather than
  guessing installed versions.
- Use `reqwest` with rustls and redirects disabled, bounded timeouts/response
  sizes and query chunking/pagination/detail caps.
- Cache advisory query results and full advisory details in one URL-bound
  versioned JSON document with atomic replacement and explicit load/freshness
  statuses; offline mode performs no network I/O.
- Evaluate only explicit affected version lists and `SEMVER` ranges; map
  advisory textual severity labels to five stable rules with default medium
  and recorded severity source.
- Record dependency license metadata only from npm lockfile fields; do not
  classify licenses or present legal advice; full workspace license audit
  remains Career 10.

## Tests executed and results

Commands (2026-12-18, after implementation commit `7ef27cb`):

```bash
CARGO_BUILD_JOBS=2 cargo fmt --all -- --check
CARGO_BUILD_JOBS=2 cargo clippy --workspace --all-targets -- -D warnings
CARGO_BUILD_JOBS=2 cargo test --workspace --all-targets
CARGO_BUILD_JOBS=2 cargo install --path crates/rss-cli --root /tmp/rss-cli-install --debug
/tmp/rss-cli-install/bin/rss --version
/tmp/rss-cli-install/bin/rss scan --help
```

Installed-binary offline end-to-end check: a temporary Cargo fixture with
`demo-vuln 1.0.0` and a prepopulated synthetic cache (`GHSA-demo-1`,
`database_specific.severity = "HIGH"`, fixed `1.0.1`) was scanned with
`/tmp/rss-cli-install/bin/rss scan repo --config repo/.rss.toml --format json`
and text mode.

Results:

- `cargo fmt --all -- --check` — passed.
- `cargo clippy --workspace --all-targets -- -D warnings` — passed, no warnings.
- `cargo test --workspace --all-targets` — passed: **151 tests, 0 failed**:
  - `rss-core` unit tests: 71 passed.
  - `rss-core` schema compatibility tests: 3 passed.
  - `rss-sca` unit tests: 31 passed (SemVer/ranges, advisory evaluation/
    withdrawn/unsupported ranges/references, rules catalogue/severity mapping,
    inventory Cargo/npm/direct/transitive/non-registry/malformed/limits/name
    validation/license metadata, cache roundtrip/freshness/status validation/
    oversized rejection, bounded client querybatch/pagination/response limits/
    redirects/ID mismatch/unsafe URLs).
  - `rss-sca` engine integration tests: 7 passed (mock-OSV vulnerable Cargo+npm
    fixture with 3 findings/deterministic inventory/cache persistence;
    non-vulnerable fixed/withdrawn fixture with 0 findings; unsupported/
    malformed/missing-lockfile diagnostics; offline fresh reuse and stale
    reporting; stale cache fallback and source failure; corrupt cache;
    cancellation).
  - `rss-secrets` unit tests: 13 passed; fixture evaluation tests: 4 passed
    (unchanged).
  - `rss-cli` basics: 7 passed; discovery: 6 passed; SCA CLI: 3 passed; scan:
    6 passed.
- Development install succeeded (`rss 0.1.0`); `rss scan --help` showed the
  command options.
- Installed binary JSON check exited `0`, status `completed`, 1 finding
  (`RSS-SCA-002`, severity `high`, advisory `GHSA-demo-1`, freshness `fresh`,
  remediation mentions `1.0.1`), dependency `demo-vuln@1.0.0` with
  `advisory_ids=["GHSA-demo-1"]`, metadata source `OSV`, cache status
  `loaded`, `queries_from_network=0`, `queries_cache_hits=1`, and SCA
  limitations. Text output included the finding, dependency line with
  `advisories=GHSA-demo-1`, and remediation.

## Security checks performed

- Manifest/lockfile parsing uses bounded, non-executing TOML/JSON only; no
  shell/package-manager/build-script execution.
- Package/version/requirement validation rejects traversal, separator,
  control-character and oversized hostile values (unit tests); inventory,
  diagnostic, nesting depth, findings and detail-fetch limits enforced.
- Cache path handling uses bounded reads, source-URL binding, size limit,
  create-new temp file, sync and atomic rename; corrupt/oversized/source-
  mismatched caches are refused/reported; tests cover each status.
- HTTP client: rustls, redirects disabled, timeout/connect timeout, 8 MiB
  streaming cap, response-size/content validation, safe error strings, no
  credentials in source URL, tested against local mock TCP servers for
  redirect rejection, oversized response, malformed counts/IDs/tokens,
  pagination and mismatched advisory IDs.
- Advisory identifiers are validated before URL/cache use; advisory reference
  URLs are restricted to HTTP(S), credentials/control characters rejected and
  capped; advisory summaries strip control characters and are bounded;
  adversarial prompt-injection/terminal-escape/secret text in mock advisories
  is redacted and does not change findings.
- Cancellation test interrupts a delayed mock OSV request and pre-cancelled
  context returns `Cancelled`; offline mode verified to make zero network
  requests; malformed manifests/lockfiles surface error diagnostics and exit
  `3`.
- No unsafe code (`unsafe_code = "forbid"`). New dependency `reqwest` reviewed
  for purpose, maintenance and permissive license; new transitive licenses
  summarize as MIT/Apache-2.0/ISC/BSD-3-Clause/Unicode-3.0/CDLA-Permissive-2.0/
  Zlib/BSL-1.0 option/LGPL-2.1-or-later option with no GPL-only/AGPL-only
  dependency found. Data-source license provenance documented in
  `docs/SCA_ENGINE.md` (OSV schema/service Apache-2.0; RustSec CC0-1.0 with
  marked CC-BY-4.0 GitHub imports; GitHub Advisory Database CC-BY-4.0).

## Known limitations and unresolved defects

- Supported ecosystems are limited to Cargo (crates.io) and npm; Yarn/pnpm/bun
  lockfiles and all other ecosystems produce explicit unsupported warnings and
  are not analyzed.
- Manifest-only dependency requirements without a lockfile are inventoried as
  unresolved and not matched; no registry metadata resolution is performed.
- Advisory matching supports explicit version lists and OSV `SEMVER` ranges
  only; `GIT` and other range types, non-strict installed versions and
  unparseable ranges are reported, not evaluated. CVSS vectors are not scored;
  advisories without textual severity default to medium.
- Advisory coverage depends on OSV availability/freshness at scan time; offline
  or failed refreshes can leave results stale/incomplete (always surfaced in
  metadata/diagnostics/findings). Synthetic fixtures are small and do not
  represent real-world false-negative rates.
- Dependency license values are available only from npm lockfile metadata;
  Cargo lockfiles do not contain license data and no registry license API is
  queried. No automated license classification or legal advice is provided;
  full workspace dependency/license audit remains Career 10 (`REQ-HARD-1`).
- `sca.network_query_calls` counts engine-level batch calls (chunking inside a
  batch is not separately counted); query/freshness counts and diagnostics
  remain accurate per package query.
- No open defects found within the implemented Career 5 scope.

## Documentation updated

- `docs/SCA_ENGINE.md` (new)
- `docs/adr/0004-dependency-analysis.md` (new)
- `docs/CLI_CONTRACT.md` (SCA engine, config, diagnostics, metadata,
  limitations)
- `docs/README.md`, `CONTRIBUTING.md`
- `docs/EXECUTION_REPORT.md`, `docs/careers/CAREER_0_BASELINE.md` (status and
  traceability; committed separately with this report)

## Commit

- Implementation, tests and docs: `7ef27cb` —
  `feat: implement OSV-backed SCA dependency analysis for Cargo and npm (career 5)`
- This completion report and status updates are committed separately.

## Acceptance gate: PASSED

- Known vulnerable fixtures are detected: mock-OSV vulnerable Cargo+npm fixture
  reports critical/high/medium findings with expected rules, evidence and
  remediation; installed binary detected the offline cached Cargo fixture.
- Non-vulnerable fixtures do not trigger incorrect matches: fixed, clean,
  unrelated-package and withdrawn advisories produce zero findings.
- Data freshness and source are visible: report metadata exposes
  `sca.advisory_source`, OSV base URL, cache path/status/age, query/detail
  counts and `sca.data_freshness`; each finding records source/freshness and
  stale/unavailable diagnostics are emitted when applicable.
- Unsupported ecosystems are not silently treated as clean:
  `sca.unsupported_ecosystem` warnings and `sca.unsupported_files` metadata are
  emitted for Go/pip/Yarn fixtures, missing lockfiles are reported, and
  malformed manifests yield error diagnostics and exit `3`.
