# Software Composition Analysis (SCA) Engine

This document describes the implemented SCA engine in `crates/rss-sca`, its
supported ecosystems, advisory data source, cache and freshness rules,
matching semantics, output metadata and limitations.

## Supported ecosystems

| Ecosystem | Manifest | Lockfile | Advisory ecosystem id |
| --- | --- | --- | --- |
| Cargo / crates.io | `Cargo.toml` | `Cargo.lock` (TOML `[[package]]` format) | `crates.io` |
| npm | `package.json` | `package-lock.json`, `npm-shrinkwrap.json` (lockfileVersion 1–3) | `npm` |

- Cargo manifests are read for `dependencies`, `dev-dependencies`,
  `build-dependencies` and `target.<cfg>.*dependencies` sections. Package
  rename overrides (`package = "..."`) are respected. Requirements are retained
  as unresolved inventory entries when no lockfile is available.
- Cargo lockfiles classify packages with a `source` matching a crates.io
  registry (sparse index or git index) as queryable resolved dependencies.
  Workspace/path packages (no `source`) are counted in
  `sca.packages_local_skipped`; git/path/registry-alternative sources are
  counted in `sca.packages_non_registry` and are not matched against crates.io
  advisories. Directness is determined by manifest-declared dependency names.
- npm manifests are read for `dependencies`, `devDependencies` and
  `optionalDependencies`. npm lockfiles:
  - v2/v3 `packages` entries under `node_modules/` are inventoried with
    directness from root/declared dependency names; nested entries are
    transitive; `link` entries and workspace packages are counted and skipped.
  - v1 nested `dependencies` trees are traversed with a hard depth limit of 64.
  - `resolved` values pointing at git/file/path/local/tarball sources are
    retained as non-registry inventory and not queried.
  - A bounded `license` string (`string` or `{ "type": "..." }`, printable
    ASCII, up to 128 characters) is copied into inventory metadata when
    present. It is inventory data only and is not classified or interpreted.
- Other recognized manifests/lockfiles (for example `go.mod`,
  `requirements.txt`, `yarn.lock`, `pnpm-lock.yaml`, `Gemfile`, `pom.xml`)
  emit `sca.unsupported_ecosystem` warnings and are counted in
  `sca.unsupported_files`; they are never silently reported as clean.
- Duplicate lockfiles for the same directory/ecosystem emit
  `sca.duplicate_lockfile`; a lockfile without a manifest emits
  `sca.manifest_missing`; a manifest without a lockfile emits
  `sca.lockfile_missing` and its declarations remain unresolved.

### Parsing safety and limits

Repository files are treated as untrusted input:

- No package manager, build script, `cargo metadata`, `npm`, shell or external
  analyzer process is executed. Parsing uses non-executing TOML/JSON
  deserialization only.
- Package names and versions are validated against strict bounded character
  sets before inventory admission or query construction; hostile names,
  traversal segments, separators and control characters are rejected.
- Inventory is capped at 20,000 packages (`sca.inventory_limit_reached`); npm
  v1 nesting is capped at depth 64; diagnostics are capped at 500 per scan
  (further diagnostics increment `sca.diagnostics_truncated`); findings are
  capped at 10,000 (`sca.findings_limit`); advisory detail fetches are capped
  at 2,000 per scan (`sca.advisory_detail_limit`).
- Malformed manifests/lockfiles emit error diagnostics
  (`sca.manifest_parse_error`, `sca.lockfile_parse_error`) and make the scan
  `completed_with_errors` (exit `3`). Invalid entries are skipped with
  `sca.lockfile_invalid_entry` / `sca.manifest_invalid_entry`.
- Cancellation checkpoints run while walking packages, manifests and lockfile
  entries; HTTP requests honor cancellation and the scan deadline.

## Advisory data source: OSV

- Source: Open Source Vulnerabilities API, default
  `https://api.osv.dev` (configurable via `sca.osv_base_url`, validated to
  `http`/`https` with host and no embedded credentials).
- Query flow:
  1. `POST /v1/querybatch` with
     `{"queries":[{"package":{"ecosystem":"crates.io"|"npm","name":"..."},"version":"..."}]}`.
     Requests are chunked to 500 queries. Each response result may carry
     `vulns[].id`, `vulns[].modified` and `next_page_token`; pagination tokens
     are followed up to 20 pagination rounds per batch, subject to the 8 MiB response limit,
     with per-query advisory cap of 1,000 and token length/control-character
     validation.
  2. `GET /v1/vulns/{id}` for each referenced advisory whose detail is missing
     from the local cache or has a changed `modified` timestamp. The returned
     `id` must match the requested id.
- Request controls: rustls TLS, redirects disabled, total request timeout
  `sca.timeout_seconds` (default 20, 1–120), connect timeout capped at 10s,
  user agent `RustSecurityScanner/<version>`, 8 MiB streaming response cap.
  Error text is generic and never includes response bodies or URLs. The
  source is unavailable (warning, cached data fallback, never a hard failure
  for warnings) rather than silently skipped.
- Data is advisory metadata only. No repository source code or package names
  are uploaded in bulk; querybatch sends only package ecosystem, name and
  exact installed version for resolved dependencies (unless `sca.offline` is
  true).

### Cache and freshness

- Cache file: `sca.cache_path` if configured, otherwise
  `RSS_CACHE_DIR/advisories.json`, `XDG_CACHE_HOME/rss/advisories.json` or
  `~/.cache/rss/advisories.json`. Maximum size 64 MiB. Writes use a unique
  temporary file created with create-new semantics, sync, and atomic rename.
- Schema (`schema_version` `"1.0.0"`): `source_url`, `updated_at`, `queries`
  (key `ecosystem|name|version` → `queried_at`, `source_url`, `vuln_ids`) and
  `advisories` (id → `fetched_at`, `modified`, full OSV `advisory`).
  Entries are valid only for the configured source URL.
- Load statuses are exposed in `sca.cache_status`: `missing`, `loaded`,
  `invalid`, `oversized`, `unreadable`, `source_mismatch`. Invalid/unreadable
  caches are ignored and rewritten when possible; oversized and
  source-mismatched caches are treated as non-writable and reported with
  `sca.cache_unusable`.
- A query result is fresh when `0 <= now - queried_at < sca.fresh_hours`
  (default 24, validated 1–720; future timestamps up to 5 minutes of clock
  skew are tolerated). Online scans reuse fresh cached query results without
  contacting OSV and refresh stale results; advisory details are fetched when
  absent or when the OSV `modified` timestamp differs.
- `sca.offline = true` performs no network requests. It uses fresh or stale
  cached results and emits `sca.offline_cache_missing` for packages without
  cached query data (freshness `unavailable`) and `sca.advisory_data_stale`
  for stale entries (freshness `stale`). Offline scans never rewrite the
  cache.
- `sca.data_freshness` is one of: `fresh`, `stale`, `incomplete`,
  `unavailable`, `not_applicable` (no queryable packages).

## Advisory matching and severity

- Matching requires exact ecosystem and package-name equality, then either:
  - an explicit affected version list entry (exact string or normalized
    SemVer equality), or
  - a `SEMVER` range whose events (`introduced`, `fixed`, `last_affected`,
    `limit`) evaluate to an interval containing the installed strict SemVer
    version (`0` interpreted as `0.0.0`). Pre-release ordering and build
    metadata follow SemVer 2.0.0; pre-release comparisons are exact to the
    standard ordering.
- Withdrawn advisories (`withdrawn` non-empty) are never matched and are
  counted in `sca.advisories_withdrawn`.
- Non-`SEMVER` range types (e.g. `GIT`) are skipped with
  `sca.unsupported_range_type`; unparseable ranges and non-strict installed
  versions are reported with `sca.unparseable_range` and
  `sca.unparseable_version`.
- Severity label lookup order: matched affected entry `database_specific` /
  `ecosystem_specific` `severity`, then advisory-level `database_specific`
  `severity`. Accepted labels (case-insensitive): `critical`, `high`,
  `moderate`/`medium`, `low`, `none`/`info`/`informational`. With no label,
  severity defaults to `medium`; the source is recorded in evidence as
  `severity_source`.
- Each match produces one high-confidence finding mapped to a stable rule:

| Rule | Severity |
| --- | --- |
| `RSS-SCA-001` | critical |
| `RSS-SCA-002` | high |
| `RSS-SCA-003` | medium |
| `RSS-SCA-004` | low |
| `RSS-SCA-005` | informational |

- Each finding carries the package location (`type: package`, ecosystem,
  name, version, manifest/lockfile path) and evidence attributes:
  `advisory_id`, `advisory_source` (`OSV`), `advisory_source_url`,
  `ecosystem`, `package`, `installed_version`, `direct_dependency`,
  `source_path`, `affected_ranges`, `fixed_versions`, optional
  `remediation_version`, `severity_source`, `data_freshness`,
  `license_status` (`not_evaluated`), optional `advisory_modified`,
  `advisory_published` and `aliases`. Advisory summary and URLs are bounded,
  sanitized (HTTP/HTTPS only, no embedded credentials, control characters
  rejected) and passed through centralized redaction; URLs containing secret
  query parameters are redacted. Advisory text is treated as untrusted data
  and never interpreted as instructions.
- Remediation selects the lowest listed fixed version greater than the
  installed version, with explicit upgrade/regenerate-lockfile/rescan guidance;
  when no fixed version is listed, the finding says so and recommends vendor
  mitigations, compensating controls or removal/replacement.
- `Dependency.advisory_ids` is populated with the matched advisory identifiers
  for each package-version.

## Metadata keys

Report metadata contains `sca.advisory_source` (`OSV`), `sca.osv_base_url`,
`sca.offline`, `sca.fresh_hours`, `sca.cache_path`, `sca.cache_status`,
`sca.cache_updated_at`, `sca.cache_age_seconds`, `sca.cache_queries_stored`,
`sca.advisories_cached`, `sca.data_freshness`, `sca.queries_total`,
`sca.queries_cache_hits`, `sca.queries_from_network`, `sca.queries_failed`,
`sca.queries_missing`, `sca.queries_stale_cached`, `sca.network_query_calls`,
`sca.advisory_details_fetched`, `sca.advisory_details_failed`,
`sca.advisory_details_missing`, `sca.packages_inventoried`,
`sca.packages_resolved`, `sca.packages_queryable`,
`sca.packages_with_license`, `sca.packages_without_advisory_data`,
`sca.packages_unresolved`, `sca.packages_non_registry`,
`sca.packages_local_skipped`, `sca.manifests_parsed`,
`sca.lockfiles_parsed`, `sca.unsupported_files`, `sca.inventory_truncated`,
`sca.advisories_evaluated`, `sca.advisories_matched`,
`sca.advisories_withdrawn`, `sca.findings`, `sca.rule_set_version` and
`limitations` (multi-line limitation text copied into `report.limitations`).

## Diagnostic codes

Inventory/lockfile:

- `sca.unsupported_ecosystem` (warning)
- `sca.supported_ecosystems` (info)
- `sca.manifest_parse_error`, `sca.lockfile_parse_error` (error)
- `sca.manifest_invalid_entry`, `sca.lockfile_invalid_entry` (warning/error)
- `sca.lockfile_missing`, `sca.manifest_missing` (warning)
- `sca.duplicate_lockfile`, `sca.lockfile_version_unknown`,
  `sca.lockfile_depth_limit` (warning)
- `sca.inventory_limit_reached` (error), `sca.diagnostics_truncated` (info)

Advisory source/cache:

- `sca.cache_unusable`, `sca.cache_write_failed`, `sca.cache_not_writable`
  (warning)
- `sca.advisory_source_unavailable` (warning)
- `sca.offline_cache_missing`, `sca.advisory_coverage_incomplete`,
  `sca.advisory_data_stale` (warning)
- `sca.advisory_detail_unavailable`, `sca.advisory_details_missing`,
  `sca.advisory_detail_limit`, `sca.advisory_detail_fetch_aborted` (warning)
- `sca.unsupported_range_type`, `sca.unparseable_range`,
  `sca.unparseable_version`, `sca.findings_limit` (warning)

## Data-source and dependency licenses

Advisory data provenance and licensing:

- OSV schema (`ossf/osv-schema`) is licensed under Apache-2.0.
- The OSV service implementation (`google/osv.dev`) is licensed under
  Apache-2.0. OSV aggregates advisories from upstream databases that retain
  their own terms and attribution requirements.
- RustSec Advisory Database (`rustsec/advisory-db`): content is CC0-1.0 public
  domain except advisories imported from the GitHub Advisory Database, which
  are explicitly marked CC-BY-4.0 and carry a source `url` for attribution.
- GitHub Advisory Database (`github/advisory-database`): CC-BY-4.0, including
  npm advisories imported from the npm Security Advisories Database.
- Findings retain advisory IDs, aliases and sanitized source reference URLs so
  attribution links remain visible; downstream redistribution of advisory text
  must preserve applicable upstream attribution and license notices.

Project dependency license review for this career's added dependency:

- `reqwest` 0.12 (default features disabled; features `json`, `rustls-tls`,
  `stream`) is MIT OR Apache-2.0. Its resolved transitive dependency tree in
  `Cargo.lock` is permissive/optionally dual-licensed (MIT, Apache-2.0,
  Apache-2.0/MIT, ISC, BSD-3-Clause, Unicode-3.0, Zlib, CDLA-Permissive-2.0,
  BSL-1.0 option, LGPL-2.1-or-later option) with no GPL-only/AGPL-only
  dependency identified by `cargo metadata` package license expressions on
  2026-12-18.
- Direct dependencies of `rss-sca`: workspace `rss-core`; `async-trait`,
  `reqwest`, `serde`, `serde_json`, `time`, `tokio`, `toml`, `url` — all
  MIT and/or Apache-2.0 (except `time` is MIT OR Apache-2.0 and `tokio` MIT).
  Dev dependency `tempfile` is MIT OR Apache-2.0.
- This review records license metadata only; it is not legal advice. A full
  transitive license/advisory audit of the entire workspace remains Career 10
  (`REQ-HARD-1`).

## Evaluation and limitations

Implemented tests cover vulnerable/non-vulnerable Cargo and npm fixtures,
explicit version lists and SEMVER ranges, fixed and withdrawn advisories,
transitive and direct classification, non-registry and local packages,
malformed/unsupported/missing lockfiles, offline fresh/stale/missing caches,
corrupt/oversized/source-mismatched caches, mock-OSV querybatch pagination,
failures/fallback, response size/redirect/ID validation, hostile advisory
text/URL redaction, cancellation and CLI JSON/text output. Synthetic fixtures
are small and do not measure real-world false-negative rates.

Known limitations:

- Only Cargo (crates.io) and npm manifests/lockfiles are supported. Yarn, pnpm,
  bun, Go, Maven, Gradle, RubyGems, Composer, pip/Poetry and other ecosystems
  are unsupported and reported explicitly.
- Cargo.lock does not contain license metadata and no registry license API is
  queried; dependency license values are therefore available only when present
  in npm lockfile entries. RSS does not classify licenses or provide legal
  advice.
- Severity uses textual advisory labels only; CVSS vectors are not scored.
  Advisories without a label default to medium.
- OSV `SEMVER` ranges and explicit version lists are supported; `GIT` and
  other range types are not. Ecosystem-specific version rules beyond SemVer
  are not implemented.
- Lockfile resolution is based on the committed inventory; manifest ranges
  without a lockfile are reported unresolved and never guessed.
- Advisory coverage reflects OSV data at scan time and can be stale,
  incomplete or unavailable; absence of findings does not prove dependencies
  are vulnerability-free.
- License metadata must be reviewed separately; no legal classification is
  performed.
