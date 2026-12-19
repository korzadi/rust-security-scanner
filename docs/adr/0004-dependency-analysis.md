# ADR 0004 — Dependency Analysis (SCA) via OSV and Local Cache

- Status: Accepted
- Date: 2026-12-18
- Career: 5
- Rule set version: `1.0.0`

## Context

Career 5 requires an SCA engine for explicitly supported ecosystems, safe
manifest/lockfile parsing, direct and transitive dependency inventory, a
documented vulnerability data source, freshness-aware caching, explicit
unavailable/stale handling, affected ranges/remediation guidance and a review
of data-source and dependency licenses. Repository manifests/lockfiles are
untrusted input and must not cause command execution, network abuse, path
escapes or unbounded resource use.

## Decision

1. **New crate `crates/rss-sca`** implements `rss_core::Engine` with engine name
   `sca`, rule version `1.0.0`, high confidence and category `sca`. It depends
   on workspace `rss-core` plus `reqwest` (rustls, no default features),
   `serde`, `serde_json`, `time`, `tokio`, `toml`, `url` and `async-trait`.
2. **Initial ecosystems**: Cargo/crates.io and npm. Parsing uses
   non-executing `toml`/`serde_json` deserialization only (no `cargo metadata`,
   `npm`, build scripts or shell commands). Package names and versions are
   validated to strict bounded character sets. Inventory, diagnostics, depth,
   detail-fetch and finding caps are enforced. Other ecosystems/lockfiles are
   reported with explicit warning diagnostics and never treated as clean.
3. **Advisory source: OSV API** (`https://api.osv.dev` by default). Querybatch
   requests send only ecosystem/name/exact installed version; advisory details
   are fetched per missing/changed id. Requests use disabled redirects, bounded
   timeouts, 8 MiB response cap, query chunking at 500, pagination cap (20
   rounds), ID/timestamp/token validation and generic error text without URLs
   or bodies. A bounded `OsvClient` wraps `reqwest` with rustls.
4. **Local cache**: one versioned JSON file (default under the RSS cache
   directory, overridable by `sca.cache_path`), capped at 64 MiB, bound to the
   configured source URL, written via unique temp file + sync + atomic rename.
   Queries are fresh for `sca.fresh_hours` (default 24, 1–720). Invalid,
   oversized, unreadable and source-mismatched caches are reported explicitly
   and never silently trusted. `sca.offline = true` makes zero network calls
   and reports missing/stale cache explicitly. Freshness/source/count metadata
   is always emitted.
5. **Matching semantics**: exact ecosystem + package identity, explicit
   affected version lists, and OSV `SEMVER` range events
   (`introduced`/`fixed`/`last_affected`/`limit`, `0` = `0.0.0`) evaluated by a
   native strict SemVer parser. Withdrawn advisories are skipped. Unsupported
   range types (`GIT`, etc.), unparseable ranges and non-strict installed
   versions are reported, not silently ignored. Severity uses advisory
   `database_specific`/`ecosystem_specific` labels with `medium` default and
   records its source. Five rule ids (`RSS-SCA-001`…`005`) map to the five
   severity buckets.
6. **Evidence and remediation**: findings point at the package location and
   carry advisory id/source, matched affected range descriptions, fixed
   versions, lowest fixed remediation version when applicable, aliases,
   timestamps, directness, source path, data freshness and severity source.
   Advisory summary/reference text is bounded, sanitized (HTTP(S) only, no
   credentials, control characters stripped/rejected) and redacted through
   `rss_core::redact`. Advisory text is never interpreted as instructions.
   Matched advisory ids are also copied to `Dependency.advisory_ids`.
   `Dependency.license` is populated only from bounded npm lockfile `license`
   metadata; no legal classification is performed.
7. **Reporting**: metadata exposes source URL, cache path/status/age, query
   counts, detail counts, inventory counts, freshness and rule-set version;
   limitations are returned in engine metadata and merged into
   `report.limitations`. CLI `rss scan` runs `secrets` and `sca` engines
   together and prints dependency inventory in text output.
8. **Data-source/dependency license review**: documented in
   `docs/SCA_ENGINE.md` (OSV schema/service Apache-2.0; RustSec CC0-1.0 except
   CC-BY-4.0 GitHub-imported advisories; GitHub Advisory Database CC-BY-4.0;
   `reqwest` and new direct/transitive crates permissive; full audit deferred
   to Career 10).

## Alternatives considered

- **Embed/bundle a vulnerability database or depend on `cargo-audit`'s RustSec
  crate**: RustSec alone does not cover npm; bundling/updating databases
  increases release size and freshness complexity; shelling out to external
  scanners adds executable supply-chain and parser-isolation risk. OSV covers
  both supported ecosystems through a documented JSON API.
- **Query OSV per package sequentially**: too slow and chatty; querybatch with
  bounded chunking and explicit detail fetches reduces requests while keeping
  response parsing strict.
- **Trust `Cargo.toml` requirements as versions**: ranges are not installed
  versions and would produce false matches; unresolved entries are retained
  for inventory and marked unresolved/unqueryable until a lockfile exists.
- **Silent clean result on network failure**: rejected; source failures fall
  back to cache where possible and emit freshness/coverage diagnostics so
  missing coverage is visible.
- **Always perform network requests**: rejected; `sca.offline` plus local cache
  supports air-gapped/CI use and explicit freshness reporting.
- **Score CVSS vectors**: textual severity labels cover published advisory
  buckets and avoid overstating precision; CVSS scoring can be added later.

## Consequences and limitations

- Only Cargo and npm are supported; Yarn/pnpm/bun lockfiles and other
  ecosystems produce explicit unsupported diagnostics.
- Cargo crate licenses are unavailable from lockfiles; license metadata is not
  a legal determination.
- Advisory coverage depends on OSV freshness/network availability; results can
  be stale or incomplete, which is surfaced in metadata, diagnostics and
  finding evidence.
- Non-SEMVER range types and CVSS-only severities are not evaluated.
- OSV requests transmit package names/versions of resolved dependencies to
  `api.osv.dev` unless offline mode is enabled; source code is never sent.
