# ADR-0006: Passive DAST engine and network safety policy

- Status: Accepted (Career 7)
- Date: 2026-12-22
- Deciders: principal engineering agent

## Context

Career 7 requires bounded, non-destructive web/API checks against explicitly
authorized targets. The engine must prevent SSRF (cloud metadata, private
ranges), DNS rebinding, redirect-based policy bypass and unbounded resource
use, without claiming capabilities (authentication flows, injection testing)
that a passive scanner cannot honestly provide.

## Decision

1. **New crate `rss-dast`** implementing the existing `Engine` contract; the
   orchestrator, finding model, redaction and lifecycle are reused unchanged.
2. **Decide on resolved addresses, never hostnames.** Every hop is resolved
   through a `TargetResolver` abstraction and each candidate address is
   classified by an exhaustive IPv4/IPv6 policy. Hostname blocklists exist
   only for well-known cloud metadata names and can never allow-list
   anything.
3. **Pin connections to policy-approved addresses** (`reqwest`
   `Client::resolve`) and re-resolve on every hop. This closes the
   check-to-use gap that makes validate-then-connect designs vulnerable to
   DNS rebinding.
4. **Manual redirect loop.** The HTTP client disables automatic redirects
   and ambient proxy support (`no_proxy`); the engine fetches each hop so
   every destination is re-validated against scheme/port/address policy
   before contact. Ambient proxies would bypass IP pinning and leak target
   metadata, so they are explicitly rejected.
5. **Cloud metadata is unconditionally blocked** (addresses and hostnames);
   `allow_private_targets` only unlocks loopback/private ranges for
   authorized local labs.
6. **Two independent HTTP paths.** Requests use the fully verifying reqwest
   client. Certificate validity is observed through a separate rustls
   handshake with verification disabled, used strictly for reading
   certificate contents — never for trust decisions. This keeps TLS-rule
   coverage without reimplementing chain validation.
7. **Bounded evidence.** Response bodies are never stored; header count and
   value length, cookie-header count and cookie-name length are capped at
   parse time; cookie values are discarded before any finding exists.
8. **New dependency review.** `x509-parser` (MIT/Apache-2.0, maintained,
   pure Rust) added for certificate validity parsing; `rustls`,
   `tokio-rustls` and `rustls-pki-types` were already in the dependency tree
   via `reqwest` and are now direct dependencies with pinned features
   (ring-based provider; the aws-lc-rs default is avoided to keep the build
   hermetic).

## Alternatives considered

- **Auto-follow redirects with a policy callback:** rejected — reqwest's
  redirect policy is synchronous and cannot perform DNS resolution, so
  rebinding protection would be weakened.
- **Trusted-CA-aware TLS checks via platform verifier:** rejected for the
  inspection path; verification belongs to the request client, and
  duplicating trust logic would add risk, not coverage.
- **Blocking resolver (spawn_blocking around getaddrinfo):** adopted in the
  minimal form via `tokio::net::lookup_host`; a full async DNS stack
  (hickory) was rejected as an unnecessary dependency for address
  classification needs. The resolver is an abstraction, so a hardened
  resolver can replace it without engine changes.

## Security and operational consequences

- SSRF surface is limited to policy-approved addresses on configured ports;
  cloud metadata is unreachable even under misconfiguration.
- DNS rebinding cannot bypass the policy: every hop re-resolves and every
  connection is pinned to an approved address.
- Redirects cannot smuggle the engine to non-contract destinations; blocked
  hops are visible as diagnostics.
- The engine is passive by construction (GET only, single target, bounded
  hops), so operational risk to targets is minimal.
- Certification-validity observations rely on an unverified handshake; the
  design keeps that path isolated and documented (`docs/DAST_ENGINE.md`).

## Migration / rollback

The engine is additive: `scan.disabled_engines = ["dast"]` or not invoking
`rss web-scan` disables it entirely. The `[dast]` configuration section is
validated and rejects unknown fields; removing the crate restores the
Career 6 CLI behavior.
