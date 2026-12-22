# DAST engine (passive web/API assessment)

This document describes the passive web/API assessment engine (`rss-dast`,
engine name `dast`) shipped in Career 7: its scope, network safety policy,
rule catalogue, configuration, diagnostics, evaluation results and
limitations.

## Scope and non-goals

The engine performs **passive, non-destructive** checks against one
explicitly authorized URL target per scan:

- Only `GET` requests are ever sent. There is no form submission, login,
  fuzzing, brute force, header injection, denial-of-service or state-changing
  interaction of any kind.
- At most one request per redirect hop, bounded by `[dast].max_redirects`
  (hard cap 11 hops including the initial request).
- Response bodies are **never stored**; only status, capped headers, capped
  `Set-Cookie` attribute metadata, content type and body byte counts are
  retained.
- Cookie **values are never** included in findings, evidence, diagnostics or
  logs — only cookie names (sanitized, max 64 characters) and attribute
  flags.

## Authorization requirement

URL targets require an explicit authorization acknowledgement before any
network activity:

1. `ScanRequest.authorized` must be `true` (`ScanContext` rejects otherwise).
2. The CLI requires `--confirm-authorized`.
3. The engine re-checks `ctx.authorized` as defense in depth.

There is no configuration that disables this acknowledgement.

## Network safety policy

Implemented in `crates/rss-dast/src/policy.rs`; every destination — the
initial target and every redirect hop — passes through it before any
connection is opened.

### Address classification (applied to every resolved address)

Always blocked (cannot be overridden by configuration):

- Cloud metadata: `169.254.169.254`, `100.100.100.200`, `fd00:ec2::/32`
  (including the metadata address), and hostnames `metadata.google.internal`
  and `metadata.goog` (case-insensitive, trailing dot normalized).
- Link-local IPv4 `169.254.0.0/16` (covers metadata), shared-address
  `100.64.0.0/10`, IETF protocol assignments `192.0.0.0/24`, documentation
  ranges `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, benchmarking
  `198.18.0.0/15`, multicast `224.0.0.0/4`, reserved `240.0.0.0/4`,
  unspecified `0.0.0.0/8`, IPv6 `::`, `::/64` (including deprecated
  IPv4-compatible addresses), discard-only `100::/8`, multicast `ff00::/8`,
  documentation `2001:db8::/32`.

Blocked unless `[dast].allow_private_targets = true` (for authorized local
labs):

- Loopback `127.0.0.0/8` and `::1`, private `10.0.0.0/8`,
  `172.16.0.0/12`, `192.168.0.0/16`, unique-local `fc00::/7` (minus the
  always-blocked metadata prefix), link-local `fe80::/10`.
- IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are normalized and evaluated
  under the IPv4 rules, so embedded private or metadata addresses cannot
  smuggle through.

The first policy-approved address from the resolution is selected and the
connection is **pinned** to it (`Client::resolve`), so DNS rebinding between
validation and use is ineffective.

### DNS rebinding protection

- DNS is re-resolved and re-classified on **every hop** (fresh resolution).
- Each connection is pinned to an address approved at that moment.
- The TLS inspection handshake is likewise resolved and pinned.

### URL contract

- Schemes: `http` and `https` only.
- Embedded credentials and fragments are rejected.
- The effective port must be listed in `[dast].allowed_ports`
  (default `80, 443`, 1–8 unique ports, validated in config).
- Redirect destinations are fully re-validated (scheme, port, host
  resolution, address class) before being contacted; a policy-rejected hop is
  reported (`dast.redirect_blocked_by_policy`) and never contacted.

### Transport isolation

- HTTP requests are made with a client that explicitly disables ambient
  proxy support (`no_proxy`): target traffic never traverses a proxy from
  `http_proxy`-style environment variables, which would bypass IP pinning.
- Redirect following is disabled in the HTTP client; the engine performs the
  redirect loop itself so every hop is validated.

## TLS observations

Certificate validity and negotiated protocol version are observed through a
separate inspection handshake built on `rustls` with certificate verification
deliberately disabled — it reads certificate contents only and makes no trust
decisions. All actual HTTP requests use the fully verifying client; a
self-signed or otherwise untrusted certificate therefore fails the request
path (reported as a diagnostic) while still being observable for validity
analysis.

Limitations: TLS versions below 1.2 cannot be tested with the bundled stack
(a server that only negotiates legacy TLS fails the inspection handshake and
is reported as a diagnostic, not as proof of weak TLS); certificate chain
validity, revocation and transparency are not analyzed (that is the
verifying client's job on the request path).

## Rule catalogue (rule set `1.0.0`)

All rules are category `dast`, engine `dast`. Findings carry the request URL
as location and structural evidence (cookie names, attribute flags); no
response bodies, cookie values or arbitrary header values are retained.

| Rule | Title | Severity | Confidence | Applies to |
| --- | --- | --- | --- | --- |
| `RSS-DAST-001` | Target served over cleartext HTTP | medium | high | initial response over `http` |
| `RSS-DAST-002` | HTTPS target redirects to cleartext HTTP | high | high | any https→http hop transition |
| `RSS-DAST-003` | HTTPS response without Strict-Transport-Security | low | high | https responses |
| `RSS-DAST-004` | HTML response without Content-Security-Policy | medium | high | `text/html` responses |
| `RSS-DAST-005` | Response without X-Content-Type-Options | low | high | every response |
| `RSS-DAST-006` | Response without Referrer-Policy | informational | high | every response |
| `RSS-DAST-007` | Cookie set over HTTPS without the Secure attribute | medium | high | https Set-Cookie |
| `RSS-DAST-008` | Cookie set without the HttpOnly attribute | low | high | every Set-Cookie |
| `RSS-DAST-009` | Cookie uses SameSite=None without Secure | high | high | every Set-Cookie |
| `RSS-DAST-010` | Cookie set over cleartext HTTP | medium | high | http Set-Cookie |
| `RSS-DAST-011` | Server header discloses a version | informational | low | `Server` value containing digits |
| `RSS-DAST-012` | X-Powered-By header discloses technology | informational | high | `X-Powered-By` present |
| `RSS-DAST-013` | TLS certificate has expired | high | high | observed leaf certificate |
| `RSS-DAST-014` | TLS certificate expires within 30 days | low | high | observed leaf certificate |

Header rules evaluate every observed response; cleartext/downgrade rules
evaluate hop transitions; cookie rules evaluate per `Set-Cookie` header with
the cookie name as finding discriminator (up to 20 cookie headers per
response, values discarded at parse time).

## Configuration (`[dast]` in `.rss.toml`)

| Setting | Default | Meaning |
| --- | --- | --- |
| `allow_private_targets` | `false` | Permit private/loopback targets for authorized local labs; cloud metadata stays blocked regardless. |
| `timeout_seconds` | `10` | Per-request total timeout (1–120 seconds). |
| `connect_timeout_seconds` | `5` | Per-request connect/TLS-handshake timeout (1–60 seconds). |
| `max_response_bytes` | `65536` | Hard cap on bytes read per response body (1024–10485760); bodies are counted, not stored. |
| `max_redirects` | `5` | Maximum redirect hops (0–10). |
| `max_concurrency` | `4` | Reserved bound for request concurrency (1–16); the engine currently issues sequential requests for its single target. |
| `user_agent` | `RustSecurityScanner/<version>` | User-Agent header (1–200 printable characters). |
| `allowed_ports` | `[80, 443]` | Effective ports the engine may contact (1–8 unique ports); every hop is re-checked. |

Engine-level bounds independent of configuration: 100 response headers per
response, 1024 characters per header value, 20 `Set-Cookie` headers per
response, 16 resolved addresses per host, 64-character cookie names.

## Diagnostics

See "DAST-engine diagnostic codes" in `docs/CLI_CONTRACT.md`. First-hop
failures are error diagnostics (`completed_with_errors`, exit `3`); redirect
chain truncations and TLS inspection failures are warnings that keep the scan
`completed`.

## Evaluation

Automated evaluation lives in the crate test suites and runs in CI:

- Unit tests (`crates/rss-dast/src`): 29 tests covering address
  classification (public/private/metadata/IPv4-mapped/discard/documentation),
  URL validation, cookie attribute parsing and sanitization, every rule's
  positive and negative case, expiry-window boundaries, evidence redaction
  (no cookie or header values in serialized findings) and catalog validity.
- Engine tests (`crates/rss-dast/tests/dast_engine.rs`): 17 scripted-client
  tests covering clean/finding paths, DNS rebinding across a redirect hop
  (blocked), redirect-to-disallowed-port (blocked), cross-host redirects
  (validated and followed), redirect limit, first-hop failure, private
  targets without opt-in, always-blocked metadata hosts (with and without
  `allow_private_targets`), cancellation between hops, truncation counting
  and pinned-connection enforcement.
- Local test lab (`crates/rss-dast/tests/testlab.rs`): 7 tests against real
  loopback servers — header findings, redirect chains, oversized-response
  truncation, closed ports, TLS certificate validity parsing against rustls
  servers with generated self-signed fixtures (valid and 7-day certificates;
  the expiry logic itself is unit-tested with synthetic validity windows).
- CLI tests (`crates/rss-cli/tests/cli_web_scan.rs`): 4 end-to-end tests of
  the `rss web-scan` command, including the mandatory
  `--confirm-authorized` gate and JSON report shape.

## Known limitations

- Passive observations only: no authentication, session lifecycle, business
  logic, injection testing or coverage beyond the single requested URL and
  its redirect chain.
- Header checks are presence-based; misconfigured or duplicated headers with
  wrong values (for example a permissive CSP) are not yet analyzed.
- Cookie rules reflect only the flags observed on responses seen during the
  scan.
- TLS observations cannot prove absence of legacy TLS versions and do not
  analyze chains, revocation or transparency.
- The engine issues sequential requests for its single target;
  `max_concurrency` is a reserved bound.
- `robots.txt` is not consulted; the tool performs a single GET per hop and
  nothing else, but operators should confirm authorization before scanning.
