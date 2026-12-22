# Career 7 completion report — Passive web and API assessment

## Scope completed

- New crate `crates/rss-dast` implementing the shared `Engine` contract for
  one authorized URL target per scan: transport, TLS certificate validity,
  security-header, cookie-attribute and redirect-downgrade checks.
- Network safety policy (`policy.rs`): exhaustive IPv4/IPv6 classification,
  unconditional cloud-metadata blocking (addresses and hostnames),
  scheme/port/userinfo/fragment URL contract, first-approved-address
  selection with connection pinning.
- DNS rebinding protection: fresh resolution + policy classification on
  every hop (including redirect destinations and TLS inspection), with
  connections pinned to approved addresses.
- Bounded HTTP client (`client.rs`): no auto-redirects, no ambient proxies,
  connect/total timeouts, hard response-size cap with truncation accounting,
  header/cookie retention caps, bodyless evidence.
- TLS inspector: separate rustls handshake with verification disabled used
  only to read certificate validity dates and negotiated protocol version;
  all HTTP requests use the fully verifying client.
- Deterministic rule set (`checks.rs`): 14 rules (`RSS-DAST-001` …
  `RSS-DAST-014`) with metadata, references, remediation, per-rule positive
  and negative tests; cookie values discarded at parse time.
- CLI: `rss web-scan <URL> --confirm-authorized` with text/JSON output,
  progress, cancellation, stable exit codes; engine reported as `dast` and
  disableable via `scan.disabled_engines`.
- Configuration: `[dast]` section extended with validated
  `allowed_ports` (default `80, 443`); unknown fields rejected as before.

## Files and modules changed

- Added: `crates/rss-dast/{Cargo.toml, src/{lib,policy,resolver,client,checks,engine}.rs,
  tests/{dast_engine,testlab}.rs, tests/fixtures/{cert-valid,key-valid,cert-soon,key-soon}.pem}`.
- Modified: `Cargo.toml` (workspace member + pinned rustls/tokio-rustls/
  rustls-pki-types/x509-parser workspace deps), `Cargo.lock`,
  `crates/rss-core/src/config.rs` (`dast.allowed_ports` + validation +
  tests), `crates/rss-cli/{Cargo.toml, src/main.rs}` (`web-scan`),
  `crates/rss-cli/tests/cli_web_scan.rs`.
- Docs: `docs/DAST_ENGINE.md` (new), `docs/adr/0006-passive-dast-network-safety.md`
  (new), `docs/CLI_CONTRACT.md` (web-scan command, exit codes, DAST
  diagnostics), `docs/README.md` (index), `docs/EXECUTION_REPORT.md`.

## Design decisions

- Decisions are always made on resolved IP addresses, never hostnames;
  connections are pinned (`reqwest` `Client::resolve`) and DNS is
  re-resolved on every hop (ADR-0006).
- Manual redirect loop instead of client auto-follow so each destination is
  re-validated before contact; blocked hops are reported, never contacted.
- `no_proxy` is enforced explicitly: ambient proxy environment variables
  would bypass IP pinning and leak target metadata.
- Cloud metadata (`169.254.169.254`, `100.100.100.200`, `fd00:ec2::/32`,
  `metadata.google.internal`, `metadata.goog`) stays blocked even when
  `allow_private_targets` is enabled for local labs.
- Two independent HTTP paths: fully verifying reqwest client for requests;
  verification-disabled rustls inspector for certificate observation only.
- New dependency: `x509-parser` (MIT/Apache-2.0) for certificate validity
  parsing; rustls/tokio-rustls/rustls-pki-types were already in the tree via
  reqwest (ring provider pinned; aws-lc-rs avoided to keep builds hermetic).
- Evidence is structural only: response bodies never stored, cookie values
  never retained, header counts/lengths capped.

## Tests executed (exact commands)

- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test --workspace --all-targets`
- `cargo install --path crates/rss-cli --root $TMPDIR/rss-cli-install7 --debug --offline`
- Installed CLI end-to-end against a loopback lab (`python3 -m http.server`
  on `127.0.0.1:18099`, `.rss.toml` with `allow_private_targets` and the lab
  port): `rss web-scan http://127.0.0.1:18099/ --confirm-authorized --format json`
  and a run without `--confirm-authorized` to verify the refusal.

## Test results

- Full workspace: 233 tests passed, 0 failed (175 baseline + 58 new:
  29 rss-dast unit, 17 rss-dast engine tests, 7 local-test-lab tests,
  4 CLI web-scan tests, 1 config validation test).
- fmt clean; clippy `-D warnings` clean.
- Installed CLI: `status=completed`, 5 findings
  (`RSS-DAST-001/004/005/006/011`); without the authorization flag the CLI
  refuses with `forbidden` and performs no network activity (exit `2`).
- Environment note: two pre-existing discovery tests manipulate file
  permission bits and unix sockets and must run outside this machine's
  command sandbox (chmod/socket syscalls are denied there); the suite passes
  fully outside the sandbox. One pre-existing orchestrator cancellation test
  was observed to flake once under full-machine parallel load; it passes
  consistently otherwise and was not modified.

## Security checks performed

- Address classification: metadata, link-local, CGNAT, documentation,
  benchmarking, multicast, reserved, unspecified, loopback, private,
  ULA, IPv4-mapped IPv6 (normalized through IPv4 rules), discard-only and
  IPv4-compatible ranges; always-blocked vs opt-in boundaries asserted.
- Metadata hostnames blocked case-insensitively with trailing-dot
  normalization, regardless of `allow_private_targets`.
- DNS rebinding: scripted resolver returning a public address then a private
  address for the same host across a redirect hop is rejected with
  `Forbidden` before any connection to the rebound address.
- Redirect policy: cross-scheme/port/host hops re-validated; disallowed
  ports and prohibited destinations are never contacted (asserted by
  request recording).
- Authorization: missing `--confirm-authorized` exits before any network
  activity (CLI and `ScanContext`); engine re-checks `authorized`.
- Every request is pinned to a policy-approved address (mock client panics
  on unpinned requests).
- Evidence redaction: serialized findings contain no cookie values, header
  values or response bodies; control characters are sanitized in cookie
  names; `Redactor` re-applied centrally by the orchestrator.
- No ambient proxy: lab tests failed before the fix (requests reached a
  local proxy) and pass with the explicit `no_proxy` client.
- Resource limits: response truncation counted and bounded; header/cookie
  caps enforced at parse time; cancellation checked between hops.

## Known limitations and unresolved defects

- Passive observations only; no auth flows, injection testing, business
  logic or multi-page crawling. One URL target per scan, sequential requests.
- Header rules are presence-based; values (e.g. a permissive CSP) are not
  yet analyzed.
- TLS: legacy protocol versions (<1.2) cannot be tested with the bundled
  stack; chain/revocation/transparency are not analyzed.
- `max_concurrency` is a reserved bound; the engine is currently sequential.
- `robots.txt` is not consulted; operators must confirm authorization.

## Documentation updated

- `docs/DAST_ENGINE.md` (new): scope, safety policy, rule catalogue,
  configuration, diagnostics, evaluation, limitations.
- `docs/CLI_CONTRACT.md`: `rss web-scan` command contract, DAST diagnostic
  codes, metadata keys.
- `docs/adr/0006-passive-dast-network-safety.md` (new).
- `docs/README.md` index; `docs/EXECUTION_REPORT.md` status.

## Commit identifier

- `11e8e5a` — feat: implement bounded passive DAST engine with network
  safety policy (career 7)

## Acceptance gate

- Prohibited destinations are blocked: **passed** (policy + engine tests).
- Redirects cannot bypass target policy: **passed** (per-hop re-validation,
  manual redirect loop).
- No intrusive or state-changing tests are performed: **passed** (GET-only
  design, no request bodies, single target, bounded hops).
- Resource limits are enforced and tested: **passed** (timeouts, response
  cap, header/cookie caps, redirect cap, cancellation checkpoints).
- Authorization acknowledgement required: **passed** (CLI flag + core
  contract + engine defense in depth).

**Result: passed.**
