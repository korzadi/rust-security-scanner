# Cloud API, local agent, dashboard, MCP server and operations

RSS remains local-first: the cloud API, local agent, dashboard, MCP server and
external connectors are optional and require explicit configuration. Local
`rss scan`, `rss web-scan`, `rss discover` and `rss agent import` never require a
running API, an account or Cyber Core.

## 1. Running the API server

```bash
export RSS_BOOTSTRAP_TOKEN="$(openssl rand -hex 32)"   # 16-512 printable chars
rss serve \
  --bind 127.0.0.1:8080 \
  --database ./rss-cloud.sqlite3
```

- The bootstrap token is hashed with SHA-256 before storage; the raw token is
  never persisted. `bootstrap_admin` is idempotent for the same token.
- The SQLite database uses tenant-scoped tables (organizations, projects,
  users, sessions, OIDC identities, tokens, agents, scan jobs, findings, domain
  challenges, source uploads, audit events) with validated paths.
- Database encryption at rest is available through bundled SQLCipher. Set an
  environment variable (default `RSS_DB_ENCRYPTION_KEY`) to exactly 64 hex
  characters (32-byte key), or pass `--database-key-env <ENV>`. Add
  `--require-database-encryption` to refuse startup without a key. A wrong key
  fails during schema open. The key is never logged or written to the database.
- Server flags:

| Flag | Default | Meaning |
| --- | --- | --- |
| `--bind` | `127.0.0.1:8080` | Bind address (`IP:PORT`; port `0` selects an ephemeral port) |
| `--database` | `rss-cloud.sqlite3` | SQLite/SQLCipher database path |
| `--bootstrap-token-env` | `RSS_BOOTSTRAP_TOKEN` | Environment variable with bootstrap owner token |
| `--max-projects` | `100` | Maximum projects per organization |
| `--max-agents` | `50` | Maximum active agents per project |
| `--max-active-scans` | `20` | Maximum active scans per project |
| `--max-requests-per-minute` | `240` | Per-principal rate limit (at least 1) |
| `--tls-cert`, `--tls-key` | unset | PEM certificate/key; enables HTTPS (key must not be group/world accessible) |
| `--cookie-secure` | `false` | Mark session cookies `Secure` (auto-enabled with TLS) |
| `--database-key-env` | `RSS_DB_ENCRYPTION_KEY` | Environment variable with the 64-hex SQLCipher key |
| `--require-database-encryption` | `false` | Fail startup when no database key is configured |
| `--allow-unverified-domains` | `false` | Allow URL scans without a verified project domain (not recommended) |
| `--dns-server` | system resolver | Optional `IP:PORT` DNS resolver for TXT verification |
| `--retention-days` | `90` | Hourly automatic retention purge; `0` disables it (1-3650) |
| `--backup-dir` | unset | Directory for periodic encrypted online SQLite backups |
| `--backup-interval-hours` | `24` | Interval between automatic backups (1-168) |

- Optional interactive admin bootstrap: setting both `RSS_ADMIN_EMAIL` and
  `RSS_ADMIN_PASSWORD` creates an owner user in the bootstrap organization if
  the email does not exist. Setting only one fails startup.
- The dashboard is served at `/` and `/ui` (static HTML/CSS/JS, no external
  resources, CSP `default-src 'self'`, DOM `textContent` rendering, no
  `innerHTML`). Users can sign in with email/password or OIDC, or paste a
  bearer token kept only in `sessionStorage`.
- `/health` is unauthenticated and returns `status`, `service`, `api_version`,
  `schema_version` and `oidc_enabled`. Every other API route requires a bearer
  token or an interactive session cookie (login/SSO routes are public by
  necessity).

### Response envelope and errors

Successful JSON responses use `schema_version: "1.0.0"` and:
`data`, optional `pagination` (`cursor`, `has_more`), `issued_at` (RFC 3339)
and `meta` (`api_version`, `server: "rss-api"`). Errors use:

```json
{ "error": { "type": "validation", "message": "..." } }
```

| Type | HTTP status | Meaning |
| --- | --- | --- |
| `auth` | 401 | missing, malformed, revoked, expired or invalid bearer token/session |
| `validation` | 422 | invalid JSON/query/path/body schema or target URL |
| `forbidden` | 403 | authenticated but role/scope/authorization denies the action |
| `not_found` | 404 | resource absent or outside the tenant/scope |
| `conflict` | 409 | resource state conflict (e.g. already terminal, duplicate ID, DNS verification failure) |
| `limit_exceeded` | 429 | quota, rate, page, body, report or upload limit exceeded |
| `internal` | 500 | internal error without sensitive details |

Responses include `Cache-Control: no-store, max-age=0`,
`X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` and
`X-Frame-Options: DENY`.

## 2. Authentication, users, roles and scopes

### Bearer tokens

- **User tokens** (`rss_pat_...`) are created via `POST /v1/tokens` or the
  bootstrap process. Only SHA-256 hashes are stored. User tokens carry an
  organization, an optional `project_id` scope and a role (`owner` or
  `member`). Optional `expires_at` is Unix epoch seconds in the future.
- **Agent tokens** (`rss_agt_...`) are created only through agent enrollment,
  are scoped to one project, and are returned once. Agent and user tokens are
  authenticated separately and are not interchangeable.
- `owner` can manage users, projects, domains, tokens and agents, read the
  organization audit log, retrieve source snapshots and run retention within
  its scope. `member` can operate scans, findings and reports within scope.
- Project-scoped tokens can only see and operate on their own project. Tokens
  from another organization receive `404` (not found) rather than leaking
  existence; out-of-scope operations within the same organization return `403`.
- Revocation and expiry take effect on the next request. Every data-access path
  applies organization/project ownership checks in the persistence layer as
  well as handler checks.

### Interactive users, login and sessions

- Passwords are hashed with Argon2id and never returned or logged. Password
  length must be 12-256 printable characters; emails are normalized and capped
  at 254 characters.
- `POST /v1/auth/login` verifies email/password and sets an HttpOnly,
  `SameSite=Lax` `rss_session` cookie (marked `Secure` when TLS or
  `--cookie-secure` is enabled). Login attempts are rate-limited per email
  (default 10/minute). The raw session token is stored only as a SHA-256 hash
  with an expiry (default 12 hours).
- `GET /v1/auth/me` returns the authenticated user/token role and scope.
- `POST /v1/auth/logout` revokes the session in storage and clears the cookie.
- `GET /v1/users` and `POST /v1/users` are owner-only. Project-scoped owners may
  only create `member` users scoped to their own project.
- `POST /v1/users/{id}/disable` is owner-only, cannot disable the caller's own
  interactive user, and revokes all active sessions of the disabled user.

### OIDC SSO

SSO is optional and enabled by environment variables on `rss serve`:

- `RSS_OIDC_ISSUER` (issuer URL), `RSS_OIDC_CLIENT_ID`,
  `RSS_OIDC_CLIENT_SECRET`, `RSS_OIDC_REDIRECT_URI` (all required together).
- `RSS_OIDC_AUTO_PROVISION` (`1`/`true`/`yes`), `RSS_OIDC_DEFAULT_ROLE`
  (`member` default or `owner`), `RSS_OIDC_ALLOWED_EMAIL_DOMAINS` (comma list).

`GET /v1/auth/oidc/start` performs OIDC discovery from
`<issuer>/.well-known/openid-configuration`, generates state/nonce and a PKCE
S256 verifier, stores pending state in memory with an expiry, and redirects to
the authorization endpoint. `GET /v1/auth/oidc/callback` validates state/expiry,
exchanges the code with the client secret and PKCE verifier, fetches JWKS and
accepts only an RS256 ID token whose issuer, audience, expiry and nonce match
and whose `email_verified` claim is `true`. Allowed email domains are enforced.
The identity is linked by issuer/subject, linked to an existing email user, or
auto-provisioned when enabled; disabled users are rejected. A session cookie is
issued and the browser is redirected to `/ui`. OIDC discovery/token/JWKS URLs
must use HTTPS (plain HTTP only for loopback).

## 3. Domain ownership verification

URL scanning is restricted to project domains verified through DNS TXT records
by default (`require_verified_domains = true`; the CLI requires
`--allow-unverified-domains` to relax this).

- `POST /v1/projects/{id}/domains` (owner) creates or returns a challenge with
  normalized lowercase domain, `challenge_name`
  `_rss-verification.<domain>` and a random `txt_value`. IP addresses,
  `localhost`, invalid labels and malformed domains are rejected.
- `GET /v1/projects/{id}/domains` lists challenges within scope.
- `POST /v1/projects/{id}/domains/{domain}/verify` (owner) performs a bounded
  DNS TXT query (configured `--dns-server` or first nameserver from
  `/etc/resolv.conf`, default timeout 5 seconds), requires an exact TXT value
  match and marks the domain verified. Lookup failure/mismatch returns `409`;
  no DNS response can exceed bounded record/character limits.
- `DELETE /v1/projects/{id}/domains/{domain}` (owner) removes a challenge.
- When enabled, `POST /v1/scans` rejects targets whose host is not a verified
  domain or a subdomain of one for that project. Domain operations are audited
  (`domain.challenge`, `domain.verified`, `domain.delete`).

## 4. API routes

| Method and path | Access | Description |
| --- | --- | --- |
| `GET /health` | public | service health and `oidc_enabled` |
| `POST /v1/auth/login` | public | email/password login, sets session cookie |
| `POST /v1/auth/logout` | public | revokes session cookie if present and clears it |
| `GET /v1/auth/me` | user/session | current auth role/scope |
| `GET /v1/auth/oidc/start` | public | start OIDC SSO when configured |
| `GET /v1/auth/oidc/callback` | public | complete OIDC SSO callback |
| `GET /`, `/ui`, `/ui/app.js`, `/ui/style.css` | public | static dashboard |
| `GET /v1/users` | owner | list users in scope |
| `POST /v1/users` | owner | create user (`email`, `password`, `role`, optional `project_id`) |
| `POST /v1/users/{id}/disable` | owner | disable user and revoke sessions |
| `GET /v1/projects` | scoped user | list projects (`limit`, `cursor`) |
| `POST /v1/projects` | owner | create project (`name`, optional `description`) |
| `GET /v1/projects/{id}` | scoped user | fetch one project |
| `GET /v1/projects/{id}/domains` | scoped user | list domain verification challenges |
| `POST /v1/projects/{id}/domains` | owner | create domain TXT challenge |
| `POST /v1/projects/{id}/domains/{domain}/verify` | owner | verify domain via DNS TXT |
| `DELETE /v1/projects/{id}/domains/{domain}` | owner | delete domain challenge |
| `POST /v1/tokens` | owner | create scoped user token (`project_id`, `role`, `expires_at`) |
| `POST /v1/tokens/{id}/revoke` | owner | revoke user token within scope |
| `POST /v1/scans` | scoped user | queue URL scan (`project_id`, `target_url`, `authorized: true`, `options`) |
| `GET /v1/scans` | scoped user | list scan jobs (`project_id`, `limit`, `cursor`) |
| `GET /v1/scans/{id}` | scoped user | fetch scan status/summary |
| `POST /v1/scans/{id}/cancel` | scoped user | cancel a non-terminal scan |
| `GET /v1/scans/{id}/findings` | scoped user | list findings of a scan |
| `GET /v1/scans/{id}/report?format=json\|sarif\|html` | scoped user | render a completed report |
| `GET /v1/scans/{id}/source` | owner | retrieve explicit source snapshot within scope |
| `POST /v1/admin/retention` | org-wide owner | purge data older than retention window |
| `GET /v1/findings` | scoped user | filter findings (`scan_id`, `project_id`, `severity`, `category`, `status`, `limit`, `cursor`) |
| `GET /v1/findings/{id}` | scoped user | fetch one finding |
| `POST /v1/findings/{id}/status` | scoped user | update workflow status (`new`, `confirmed`, `accepted`, `resolved`) |
| `GET /v1/audit` | owner | list audit events in scope |
| `GET /v1/agents` | scoped user | list agents (`project_id`, `limit`, `cursor`), never tokens |
| `POST /v1/agents/enroll` | owner | enroll agent (`project_id`, `name`), token returned once |
| `GET /v1/agents/{id}` | scoped user | fetch agent metadata |
| `POST /v1/agents/{id}/revoke` | owner | revoke agent |
| `POST /v1/agent/heartbeat` | agent | heartbeat and credential check |
| `POST /v1/agent/claim` | agent | claim oldest queued URL scan for agent's project |
| `POST /v1/agent/scans/{id}/report` | agent | submit redacted URL scan report |
| `POST /v1/agent/scans/{id}/fail` | agent | mark claimed scan failed with bounded error |
| `POST /v1/agent/scans/import` | agent | import local repository scan report |
| `POST /v1/agent/scans/{id}/source` | agent | explicit source upload for imported scan |
| `POST /v1/agent/revoke` | agent | revoke own credentials |

`POST /v1/scans` requires `authorized: true`. `target_url` must be
`http`/`https`, have a host, include no credentials or fragment, contain no
control characters and fit in 2048 bytes, and its host must be covered by a
verified project domain unless verification enforcement is disabled. Cloud scans
are passive URL assessments executed by an enrolled local agent, which enforces
the DAST network safety policy in `docs/DAST_ENGINE.md` (prohibited address
ranges blocked by default; redirects and DNS revalidated).

### Pagination and limits

- `limit` defaults to 50 and must be between 1 and 200 (`max_page_limit`).
  Cursors are opaque base64 offsets; invalid or oversized cursors return
  `validation`.
- Request body limit defaults to 2,621,440 bytes (`DefaultBodyLimit`); bodies
  over the limit return `limit_exceeded`.
- Request reports are capped at 5,000 findings and 2 MiB serialized JSON.
- Active scans per project, projects per organization and active agents per
  project are capped.
- Rate limiting is a fixed one-minute window per authenticated token/agent
  (default 240 requests/minute) and per login email (default 10/minute).
- Source uploads are capped at 500 files and 1,500,000 characters.

### Reports, source retrieval and redaction

- Report storage is server-side sanitized: `sanitize_report_for_cloud` runs the
  central redactor over the whole report, strips all evidence `snippets` and
  reduces a local repository target path to its directory basename (never the
  operator's full filesystem path). This is defense in depth even if an agent
  failed to strip them.
- JSON reports overlay current finding workflow statuses from the findings
  table. SARIF is generated by `rss-report`; HTML is escaped, self-contained
  and served with `Content-Type: text/html; charset=utf-8`.
- Explicit source uploads are stored separately only after `explicit_opt_in:
  true`; paths are validated as relative and bounded. Only an owner token in
  scope can retrieve them through `GET /v1/scans/{id}/source`, which returns
  `scan_id`, `uploaded_at` and up to the uploaded bounded `files` list
  (`path`, `content`). Retrieval is audited as `source.download` without
  logging file contents. Missing snapshots and cross-scope lookups return `404`.
  `rss source get <SCAN_ID> --output <DIR>` downloads through the API client,
  validates each relative path, refuses symlink overwrites and keeps writes
  inside the canonical output directory; `--force` allows overwriting existing
  regular files.

### Database encryption, backups and retention

- With a SQLCipher key configured, the database is encrypted at rest and
  backups preserve encryption. `POST /v1/admin/retention` (organization-wide
  owner token; project-scoped owners are rejected) accepts optional
  `retention_days` (1-3650, default 30) and deletes scans older than the cutoff
  together with their findings and source uploads, orphaned findings, audit
  events older than the cutoff and expired sessions. The response reports the
  cutoff and counts; the action is audited as `admin.retention`.
- In `rss serve`, `--retention-days N` runs the same purge hourly (first tick
  at startup), while `0` disables it. `--backup-dir DIR` writes consistent
  online backups named `rss-backup-<unix-millis>.sqlite3` every
  `--backup-interval-hours` (first tick at startup). Backups refuse to
  overwrite an existing file.
- CLI administration: `rss db backup --database <DB> --output <PATH>
  [--key-env ENV] [--force]` and `rss db purge --database <DB>
  --retention-days <DAYS> [--key-env ENV] [--format text|json]`.

## 5. Local agent

The local agent uses project-scoped credentials, executes the same core engines
as the CLI, and uploads only redacted findings and metadata.

```bash
export RSS_API_TOKEN="<owner or project-scoped owner token>"
rss agent enroll --api-url http://127.0.0.1:8080 --project-id proj-... \
  --name local-agent --output rss-agent.json
# state file is created with mode 0600 on Unix and never prints the token
rss agent run --state rss-agent.json --once        # heartbeat + process <= 1 job
rss agent run --state rss-agent.json               # poll continuously (Ctrl-C stops)
rss agent import ./repo --state rss-agent.json     # local repo scan -> redacted import
rss agent import ./repo --state rss-agent.json --upload-source  # explicit opt-in
rss agent revoke --state rss-agent.json            # revoke and delete state file
```

- Agent state files are JSON (`base_url`, `agent_id`, `project_id`, `token`).
  `rss` refuses to read a state file accessible by group or others on Unix
  (`chmod 600`).
- `rss agent run` heartbeats, claims queued URL scans for its project, executes
  passive URL scans under the DAST safety policy, redacts/strips reports and
  submits them. Failures use the fail endpoint; a revoked agent fails closed.
- `rss agent import` scans a repository locally, uploads only the redacted report
  (no snippets) and records a repository scan job. Uploading source requires
  both `--upload-source` and server `explicit_opt_in: true`; source is never
  uploaded by default, and discovery exclusions still apply.
- Local repository scanning remains available without cloud; the agent
  `scan_repository` path and `rss scan` perform no API calls.

## 6. MCP server (stdio and Streamable HTTP)

```bash
export RSS_API_URL=http://127.0.0.1:8080
export RSS_API_TOKEN=<scoped user token>
rss mcp
```

`rss mcp` speaks newline-delimited JSON-RPC 2.0 (MCP protocol version
`2025-06-18`) over stdin/stdout. Credentials come only from environment
variables; tool arguments cannot provide tokens, shell commands, filesystem
paths or arbitrary network destinations.

Tools advertised by `tools/list` (all with strict `additionalProperties:
false` schemas and argument validation):

- `list_projects` (`limit`, `cursor`)
- `get_scanner_capabilities` (local engine/rule counts, versions, formats and
  Cyber Core-only AI status)
- `get_scan_status` (`scan_id`)
- `list_findings` (`scan_id`, `project_id`, `severity`, `category`, `status`,
  `limit`, `cursor`)
- `get_finding_details` (`finding_id`)
- `get_scan_report` (`scan_id`, `format`: `json|sarif|html`)
- `start_scan` (`project_id`, `target_url`, `authorized: true`, `options`)
- `cancel_scan` (`scan_id`)
- `update_finding_status` (`finding_id`, `status`)

Limits: input lines default to 1 MiB, tool results to 4 MiB, page size to
200/default 50. Invalid schemas/params return JSON-RPC `-32602`; malformed JSON
returns `-32700`; unknown methods return `-32601`; oversized requests or
results fail closed with bounded errors. API failures return MCP tool errors
with `isError: true` and redacted/truncated messages. The server fails closed at
startup if `RSS_API_URL` or `RSS_API_TOKEN` is missing or the URL is not
HTTPS/loopback HTTP. Resources and prompts currently return empty lists.

### Streamable HTTP transport

`rss mcp --http <IP:PORT>` serves JSON-RPC over Streamable HTTP instead of
stdio:

- `POST /mcp` accepts JSON-RPC; `initialize` returns an `Mcp-Session-Id`
  response header (and no session header is required for initialize).
  Subsequent requests must supply that header; unknown/expired sessions are
  rejected with `400`. `DELETE /mcp` terminates the session. `GET /mcp` is
  rejected with `405` and `Allow: POST, DELETE` (server-initiated SSE streams
  are not supported).
- Every HTTP request requires `Authorization: Bearer <token>`, compared in
  constant time against the value read from the environment variable named by
  `--auth-token-env` (default `RSS_MCP_HTTP_TOKEN`, 16-512 printable
  characters). The upstream `RSS_API_URL`/`RSS_API_TOKEN` still configure the
  API client used by tools.
- Limits: body size equals the MCP request cap, in-memory sessions are bounded
  (default max 1024, TTL 3600 seconds, evicted/expired), and requests are
  fixed-window rate limited per minute (`--max-requests-per-minute`, default
  240). Responses include no-store/nosniff headers.
- Optional TLS: pass both `--tls-cert` and `--tls-key` (PEM; private key must
  not be group/world accessible on Unix). Without TLS, bind to loopback or use
  a trusted reverse proxy.

### External MCP client

RSS can optionally act as a client for explicitly configured external MCP
servers; it is disabled by default and never grants implicit tool access. See
`docs/MCP_AND_INTEGRATIONS.md` for configuration, allowlists, bounds,
redaction, audit logging and the `rss mcp-client list|call` CLI.

## 7. Security verification

Executed tests (current workspace: **317 passed, 0 failed**; see
`docs/EXECUTION_REPORT.md` for commands):

- `crates/rss-api/tests/api_integration.rs`: unauthenticated access, token
  expiry/revocation, role and project scopes, cross-tenant isolation, target
  URL validation, quotas, request body limit, per-token rate limit,
  pagination/cursors, audit redaction, agent lifecycle, report redaction/snippet
  stripping, source upload opt-in/path validation and SQLite persistence.
- `crates/rss-api/tests/api_advanced.rs`: multi-user login/session/logout,
  Argon2id login failure paths, owner-only user management and disable/revocation,
  OIDC SSO authorization-code + PKCE flow (discovery/JWKS/RS256/nonce/
  email_verified/domain/JIT linking and failure modes), DNS TXT domain
  verification (UDP mock resolver, enforcement, subdomain matching, failure and
  audit), source retrieval within scope and cross-tenant denial, SQLCipher
  encryption/wrong-key failure, online backup preservation, and retention purge
  counts and audit.
- `crates/rss-agent/tests/agent_integration.rs`: enrollment, heartbeat, claim,
  passive scan execution against a lab server, report submission, failure
  reporting, revocation/self-revocation, offline local scan, repository import
  without source by default, explicit source opt-in, and token-redacted Debug.
- `crates/rss-mcp/tests/mcp_integration.rs`: stdio MCP handshake, schemas,
  argument validation, bounds/limits, malformed requests, unknown tools,
  scope/tenant denials, revoked-token fail-closed behavior, HTML escaping and
  absence of source-upload tools.
- `crates/rss-mcp/tests/mcp_transport_external.rs`: Streamable HTTP bearer
  auth, session creation/validation/deletion, GET/405 behavior, rate/body
  limits, external MCP client discovery/allowlist/tool calls, redaction,
  response bounds, audit log without arguments/credentials and client config
  validation.
- `crates/rss-integrations/tests/integrations.rs`: GitHub/GitLab issue
  deduplication markers, comments and commit statuses against mock servers,
  token/branch/field validation, HMAC-SHA256 webhook signing, retries/backoff,
  bounded responses, redaction and HTTP-loopback opt-in validation.
- `crates/rss-cli/tests/cli_cloud_ai.rs`: `rss serve` startup, `rss agent`
  enroll/run/revoke with private state file, `rss mcp` stdio flow and AI
  commands against a mock Cyber Core endpoint. Cyber Core's own
  `tests/server/test_mcp.py` covers the published AI tools.
- `scripts/smoke_cyber_core.py`: local cross-service smoke test against a real
  in-process Cyber Core server (real `rss scan` + `rss ai`
  explain/interpret-risk/summarize, paid-tenant audit, redaction and snippet
  omission, unpaid-tenant denial).

## 8. Known limitations

- Bearer tokens and sessions are stored only as SHA-256 hashes; use high-entropy
  tokens and TLS in deployments beyond loopback. Plain HTTP is accepted only
  for loopback by API/AI/integration clients that enforce it.
- SQLite/SQLCipher is single-node; no replication or multi-node clustering is
  implemented. Key rotation/rekeying is not implemented; rotate by creating a
  fresh database and importing needed data.
- Cloud URL scan execution requires an enrolled agent; there is no built-in
  remote worker fleet scheduler beyond claiming queued project jobs.
- Source uploads are bounded and retrievable only through the owner-only
  endpoint; there is no source diffing, search or automatic re-download.
- MCP resources and prompts return empty lists; Streamable HTTP does not
  implement server-initiated SSE streams. External MCP servers are treated as
  untrusted, require explicit allowlists, and are disabled by default.
- OIDC supports RS256 ID tokens only; SAML is not implemented. OIDC pending
  state is in-memory per process (single-node deployments).
- Automated dependency-vulnerability scanning of RSS dependencies via
  `cargo audit`/`cargo deny` and multi-node deployments remain outside this
  repository/tooling environment.
