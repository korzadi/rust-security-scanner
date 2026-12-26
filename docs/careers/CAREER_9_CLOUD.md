# Career 9 completion report — Cloud API, agent, MCP, integrations and Cyber Core AI

## Scope completed

- Versioned authenticated HTTP API (`crates/rss-api`) with Axum, SQLite
  persistence, organization/project tenant isolation, quotas, rate limiting,
  pagination, audit events, finding workflow statuses and static dashboard.
- Multi-user auth: email/password login with Argon2id hashes and HttpOnly
  `SameSite=Lax` sessions (Secure with TLS/`--cookie-secure`), owner-managed
  users (`/v1/users`, disable/revoke sessions), login rate limiting and
  `/v1/auth/me`/`/v1/auth/logout`.
- Optional OIDC SSO (authorization code + PKCE S256, discovery, JWKS, RS256
  ID-token validation of issuer/audience/expiry/nonce, `email_verified`
  requirement, allowed email domains, JIT linking/provisioning).
- DNS TXT project-domain verification with bounded UDP client, exact TXT match,
  optional resolver override and URL-scan enforcement enabled by default
  (`--allow-unverified-domains` to relax).
- SQLCipher encryption at rest (64-hex key from environment via
  `--database-key-env`/`RSS_DB_ENCRYPTION_KEY`, optional
  `--require-database-encryption`), consistent online backups preserving
  encryption, automatic and API/CLI retention purge by age (scans, findings,
  source uploads, audit events, expired sessions).
- Explicit source upload (disabled by default) and owner-only source retrieval
  (`GET /v1/scans/{id}/source`, `rss source get`) with path validation,
  symlink refusal and `source.download` audit events.
- Local agent (`crates/rss-agent`) with project-scoped credentials, heartbeat,
  job claiming, local passive DAST execution, redacted report submission,
  repository import, revocation/self-revocation and private (`0600`) state.
- MCP server (`crates/rss-mcp`) over stdio and optional Streamable HTTP
  (`/mcp`, bearer auth, bounded sessions, TTL/eviction, rate/body limits,
  optional TLS).
- Disabled-by-default external MCP client with explicit server/tool allowlists,
  URL validation, timeouts, response bounds, redaction and argument-free JSONL
  audit log.
- Platform integrations (`crates/rss-integrations`): GitHub/GitLab issue
  creation with deterministic `rss-finding:<id>` deduplication, issue
  comments/commit statuses, and HMAC-SHA256 signed webhooks with bounded
  retries and bounded redacted snippet-free payloads.
- Cyber Core-only AI client (`crates/rss-ai`) and explicit CLI integration
  (`rss ai explain|interpret-risk|summarize`), disabled by default and failing
  closed when Cyber Core tools are unavailable.
- CLI entry points for all optional services: `rss serve`, `rss agent
  enroll|run|import|revoke`, `rss mcp`, `rss mcp-client list|call`, `rss db
  backup|purge`, `rss source get`, `rss integrate github-issue|github-status|
  gitlab-issue|gitlab-status|webhook` and `rss ai ...`.
- Explicit source upload: disabled by default, requires CLI/agent opt-in and
  API `explicit_opt_in: true`, validates relative paths, enforces file/char
  limits and accepts one upload only from the importing agent.

## Files and modules changed

- Workspace: `Cargo.toml` (members `rss-ai`, `rss-api`, `rss-agent`,
  `rss-mcp`, `rss-integrations` plus dependencies), `Cargo.lock`, `.gitignore`
  (`rss-agent*.json`).
- `crates/rss-core/src/config.rs`: exclusive `cyber-core` AI validation,
  HTTPS/loopback rules, environment-variable token references, defaults
  disabled, `[mcp_client]` and `[integrations]` validation, tests.
- `crates/rss-ai/`: complete MCP client, redaction/bounds/timeouts,
  fail-closed tool checks, `AiProvider`/factory, mock-server tests.
- `crates/rss-api/`: `model.rs`, `store.rs` (SQLite/SQLCipher schema,
  org/project isolation, users, sessions, OIDC identities, tokens, agents,
  scans, findings, audit, domains, source snapshots, backup/retention),
  `auth.rs`, `oidc.rs`, `dns.rs`, `tls.rs`, `server.rs`, `client.rs`, `ui.rs`,
  `tests/api_integration.rs`, `tests/api_advanced.rs`.
- `crates/rss-agent/`: agent implementation and `tests/agent_integration.rs`.
- `crates/rss-mcp/`: stdio JSON-RPC server, tool schemas/validation, bounds,
  `http.rs` (Streamable HTTP), `external.rs` (external MCP client),
  `tests/mcp_integration.rs`, `tests/mcp_transport_external.rs`.
- `crates/rss-integrations/`: GitHub, GitLab and signed webhook clients plus
  report/issue renderers and `tests/integrations.rs`.
- `crates/rss-cli/`: all new commands/dependencies and
  `tests/cli_cloud_ai.rs`.
- Documentation: `CONEXION_CYBER_CORE.md`, `docs/CLOUD_API.md`,
  `docs/CLI_CONTRACT.md`, `docs/MCP_AND_INTEGRATIONS.md`,
  `docs/SECURITY_MODEL.md`, `docs/README.md`, `docs/ARCHITECTURE.md`,
  `README.md`, `docs/EXECUTION_REPORT.md`,
  `docs/careers/CAREER_10_HARDENING.md`, this report.

## Design decisions

- The API, agent, MCP, integrations and AI are optional; local CLI scanning
  never depends on cloud or AI. AI calls occur only in explicit `rss ai`
  commands.
- Bearer tokens and session tokens are opaque random values stored as SHA-256
  hashes only; user tokens (`rss_pat_...`) and agent tokens (`rss_agt_...`) are
  authenticated separately; raw tokens are returned/set once. Passwords use
  Argon2id.
- Every store query is scoped by organization and optional project; handlers
  additionally enforce roles/scopes. Cross-tenant lookups return `404`;
  same-organization out-of-scope operations return `403`.
- Stable API envelope (`schema_version` `1.0.0`, `meta`, `issued_at`,
  `pagination`) and error envelope mapped to HTTP statuses; request body
  limit, pagination cursors, quotas and fixed-window rate limits are enforced.
- Domain verification uses DNS TXT `_rss-verification.<domain>` with an exact
  random value; enforcement is on by default for URL scans.
- SQLCipher key is read from an environment variable, never logged or written
  to the database; backups preserve encryption; retention deletes only data
  older than the cutoff.
- Reports stored in the cloud always pass through `sanitize_report_for_cloud`
  (redaction + snippet removal) even if the agent already stripped snippets.
- Source upload is deliberately separate from report import and never occurs by
  default; server validates paths (`..`, absolute, `\`, `:`, control chars),
  bounds size/count and audits the opt-in. Retrieval is owner-only,
  path-validated, refuses symlink overwrites and is audited without contents.
- MCP server credentials come only from environment variables; tool schemas
  deny unknown fields; invalid params return JSON-RPC `-32602`, malformed JSON
  `-32700`, oversized requests/results fail closed. HTTP transport adds its own
  bearer auth, bounded sessions and rate/body limits; `GET /mcp` returns `405`.
- External MCP client is disabled by default, requires explicit server URLs and
  tool allowlists, disables redirects, bounds responses, redacts output, audits
  without arguments/credentials and treats external servers untrusted.
- Integrations read tokens/signing secrets only from environment variables,
  disable redirects, enforce HTTPS except explicit loopback HTTP (webhooks
  require `allow_http_webhooks`), redact report data, omit snippets from
  webhooks and deduplicate issues by deterministic marker.
- Cyber Core integration validates provider exclusivity and HTTPS/loopback HTTP,
  disables redirects, bounds input/output, redacts context, omits snippets
  unless `allow_source_code = true`, and fails closed if required AI tools are
  missing. Cyber Core publishes the three AI tools with paid-entitlement,
  audit and deterministic bounded advisory checks; a deployment that omits them
  still produces the clean "tool not exposed" error.
- Agent state files are written with mode `0600` on Unix; reading a state file
  that is group/world accessible is refused. Missing state files produce exit
  `2` configuration errors.
- `rss serve` binds explicitly in the CLI to print the actual listening address
  (including ephemeral port `0`) and uses environment variables for bootstrap
  admin, bootstrap token, OIDC and database credentials, never arguments or
  logs.

## Tests executed (exact commands)

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets
cargo build --workspace --release
rm -rf /tmp/rss-cli-install
cargo install --path crates/rss-cli --root /tmp/rss-cli-install --locked --offline
/tmp/rss-cli-install/bin/rss --version
cd /tmp/rss-smoke-repo && /tmp/rss-cli-install/bin/rss scan . --format json
```

## Test results

- `cargo fmt --all -- --check`: pass.
- `cargo clippy --workspace --all-targets -- -D warnings`: pass, no warnings.
- `cargo test --workspace --all-targets`: **317 passed, 0 failed**.
  - New/expanded for Career 9–10:
    - `rss-agent`: 3 unit + 4 integration = 7.
    - `rss-ai`: 10 unit/mock-server tests.
    - `rss-api`: 8 unit + 6 integration (`api_integration`) + 4 advanced
      integration (`api_advanced`) = 18.
    - `rss-integrations`: 3 integration tests.
    - `rss-mcp`: 4 integration + 3 transport/external = 7.
    - `rss-cli`: `cli_cloud_ai` 5 end-to-end tests (overall CLI tests 41).
    - `rss-core`: 74 unit tests including config/AI/MCP-client/integration
      validation (plus 3 schema compatibility tests).
    - Existing suites remained green (report, secrets, SCA, SAST, DAST, CLI).
- Release build: pass (`target/release/rss`, 21 MiB).
- Clean offline release install and smoke: `rss 0.1.0`; installed binary SHA-256
  `765b6e9e43de1e373f9164a480a3c768396fd109197708a5397a14b63ec6bc5c`;
  repository scan completed with JSON `schema_version` `1.0.0`, exit `0`.

## Security checks performed

- Base API integration tests (`crates/rss-api/tests/api_integration.rs`):
  health/UI headers/CSP, unauthenticated/bad-scheme rejection, role and
  project-scope enforcement, cross-tenant project/scan/finding/agent
  isolation, token revocation and expiry, target URL validation (including
  rejecting trailing control characters), quotas, body-size limit,
  pagination/cursor validation, per-token rate limit, audit redaction, agent
  enrollment/claim/report/fail/revoke/self-revoke, report snippet stripping,
  finding status overlay in reports, SARIF/HTML export, source upload
  opt-in/path traversal/limits/duplicate, SQLite persistence.
- Advanced API tests (`crates/rss-api/tests/api_advanced.rs`):
  - Multi-user login/session/logout, wrong-password/login failure paths,
    owner-only user management, disable and session revocation, login rate
    limiting.
  - OIDC SSO authorization-code + PKCE flow against a mock provider:
    discovery, JWKS, RS256 signature, issuer/audience/expiry/nonce,
    `email_verified`, allowed email domains, JIT linking/provisioning and
    failure modes.
  - DNS TXT domain verification against a mock UDP resolver, challenge
    creation, verification enforcement, subdomain matching, failure and
    `domain.*` audit events.
  - Owner-only source retrieval within scope, cross-tenant denial, unsafe
    path refusal and `source.download` audit.
  - SQLCipher encryption/wrong-key failure, online backup preservation and
    retention purge counts/audit.
- Agent integration tests (`crates/rss-agent/tests/agent_integration.rs`):
  enrollment token shape, heartbeat, job claim, passive scan execution against
  a loopback lab, redacted report, failure path when no engine applies, token
  revocation, self-revocation, offline local scan with unreachable API URL,
  redacted snippet-free repository import, explicit source upload and config
  disable refusal, token-redacted Debug output.
- MCP integration tests (`crates/rss-mcp/tests/mcp_integration.rs`): handshake,
  notification/ping, tools/list strict schemas, capabilities, scoped
  project/list/findings/report/status tools, status update,
  authorization-required start_scan, cross-scope denial, cancel conflicts,
  malformed JSON/JSON-RPC/params, unknown tool, unknown/injected argument
  fields, out-of-range limits/cursors/filters, oversized request and response,
  revoked-token fail-closed, cross-tenant errors, HTML escaping of hostile
  finding titles, absence of source/filesystem tools.
- Transport/external MCP tests (`crates/rss-mcp/tests/mcp_transport_external.rs`):
  Streamable HTTP bearer auth, session creation/validation/deletion, `GET`
  `405`/`Allow` behavior, rate/body limits; external MCP client disabled-by-
  default, allowlist, discovery/tool calls, redaction, response bounds,
  argument/credential-free audit log and config validation.
- Integrations tests (`crates/rss-integrations/tests/integrations.rs`):
  GitHub/GitLab issue deduplication markers, comments/notes and commit status
  statuses against mock servers, field/token/branch validation, HMAC-SHA256
  webhook signing, retries/backoff, bounded responses, redaction and URL/
  HTTP-loopback guards.
- AI/CLI tests (`crates/rss-cli/tests/cli_cloud_ai.rs`): disabled default,
  other-provider rejection, missing token env, HTTPS enforcement, mock Cyber
  Core handshake/tool calls, secret token and snippet never sent, snippets
  empty by default, redaction markers, missing AI tool fail-closed, CLI
  serve/agent/MCP end-to-end, agent state file mode `0600`, no token on
  stdout, revoke removes state and invalidates token.

## Known limitations and unresolved defects

- No open release-blocking defect in the implemented scope.
- The Rust test suite uses a mock Cyber Core endpoint. Cyber Core publishes the
  three required AI MCP tools and covers them in its own server test suite; a
  local cross-service smoke test (`scripts/smoke_cyber_core.py`) against a real
  in-process Cyber Core server passed (paid-tenant audit, redaction/snippet
  omission, unpaid-tenant denial). Live production deployment validation remains
  outside this repository's tests.
- SQLite/SQLCipher is single-node; no replication or multi-node clustering.
  Key rotation/rekeying is not implemented.
- OIDC SSO supports RS256 ID tokens only; SAML is not implemented; pending
  OIDC state is in-memory per process.
- MCP resources/prompts return empty lists; server-initiated SSE streams are
  not supported. External MCP servers are untrusted and disabled by default.
- Source retrieval has no diff/search/auto-download; it returns the explicit
  bounded snapshot only.
- No dedicated end-to-end CLI tests for `rss db`, `rss source`, `rss
  integrate` or `rss mcp-client` exist; those paths are covered at the API,
  library/integration and MCP transport/external levels.
- No automated end-to-end TLS listener test exists; TLS loading/serving code
  and private-key permission checks are implemented.
- External citation/notification/IDE connectors beyond GitHub/GitLab/webhooks
  are not implemented; CI integration uses the local CLI and reports.
- `cargo-audit`/`cargo-deny` were not available; automated advisory-database
  dependency scanning and license-policy enforcement were not run.
- Commercial validation gates A–C are outside this technical repository.

## Documentation updated

- `CONEXION_CYBER_CORE.md` (Spanish Cyber Core guide).
- `docs/CLOUD_API.md`, `docs/CLI_CONTRACT.md`, `docs/MCP_AND_INTEGRATIONS.md`,
  `docs/SECURITY_MODEL.md`, `docs/README.md`, `docs/ARCHITECTURE.md`,
  `README.md`, `docs/EXECUTION_REPORT.md`,
  `docs/careers/CAREER_10_HARDENING.md`.
- `docs/careers/CAREER_9_CLOUD.md` (this report).

## Commit identifier

- Committed together with this report as requested; see git history for the
  commit identifier.

## Acceptance gate

- Cross-tenant tests pass: **passed**.
- No unauthenticated access to customer resources: **passed**.
- Agent credentials can be revoked and scoped: **passed**.
- Local scanning remains functional without cloud: **passed**.
- Source code is not uploaded by default: **passed**.
- Versioned schemas, authentication, projects/scan lifecycle, tenant-scoped
  persistence, authorization in every path, quotas/pagination/limits/audit,
  agent enrollment, redacted findings/metadata default, explicit source
  opt-in/retrieval, domain verification, SQLCipher/backup/retention,
  interactive login/OIDC SSO, MCP HTTP transport/external client and
  GitHub/GitLab/webhook integrations: **passed** for implemented and tested
  scope.

**Result: passed** for the implemented Career 9 scope (including the follow-up
hardening items completed in Career 10).
