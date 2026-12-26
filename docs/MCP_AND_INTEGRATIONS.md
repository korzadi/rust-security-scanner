# MCP and External Platform Integrations

## 1. Purpose

Rust Security Scanner (RSS) can be used by compatible AI assistants and
development platforms without coupling its scanning engines to any single
provider or vendor. Model Context Protocol (MCP) is an interoperability layer;
it does not replace RSS's public API, platform APIs, webhooks or CI
integrations.

All integrations are optional. Local `rss scan`, `rss web-scan` and
`rss discover` remain fully functional without MCP, external connectors, cloud
API or AI.

## 2. MCP architecture

### 2.1 RSS MCP server (stdio and Streamable HTTP)

The optional MCP server lives in `crates/rss-mcp` and is launched with
`rss mcp`. It is an adapter over the authenticated RSS HTTP API: JSON-RPC 2.0,
protocol version `2025-06-18`. It implements `initialize`,
`notifications/initialized`, `ping`, `tools/list`, `tools/call`,
`resources/list` (empty) and `prompts/list` (empty).

Tools exposed through `tools/list` (each with a strict
`additionalProperties: false` schema and argument validation):

- `list_projects` — list projects visible to the configured token.
- `get_scanner_capabilities` — local engines, rule counts, versions, report
  formats and AI-provider status.
- `get_scan_status` — retrieve an authorized scan's status and summary.
- `list_findings` — filtered, paginated findings in token scope.
- `get_finding_details` — one finding and its redacted evidence summary.
- `get_scan_report` — report in `json`, `sarif` or `html` format.
- `start_scan` — queue a passive URL scan for an authorized project/target;
  requires `authorized: true`.
- `cancel_scan` — cancel a non-terminal scan in scope.
- `update_finding_status` — update workflow status in scope.

Transports:

- **stdio** (default): newline-delimited JSON-RPC on stdin/stdout. Upstream
  credentials are read only from `RSS_API_URL` and `RSS_API_TOKEN`.
- **Streamable HTTP** (`rss mcp --http <IP:PORT>`): serves `POST /mcp` and
  `DELETE /mcp`; `GET /mcp` returns `405` with `Allow: POST, DELETE`
  (server-initiated SSE streams are not supported). `initialize` establishes an
  `Mcp-Session-Id`; later requests must present it and `DELETE` terminates the
  session. Every request requires `Authorization: Bearer <token>`, matched in
  constant time against the environment variable named by `--auth-token-env`
  (default `RSS_MCP_HTTP_TOKEN`, 16-512 printable characters). Upstream
  `RSS_API_URL`/`RSS_API_TOKEN` are still required for tool execution.
- Optional TLS for HTTP transport: `--tls-cert` and `--tls-key` (both required;
  private key must not be group/world accessible on Unix). Without TLS bind to
  loopback or front it with a trusted TLS reverse proxy.

Security controls implemented:

- Credentials are read only from environment variables; tool arguments cannot
  supply API tokens, shell commands, filesystem paths or unrestricted network
  destinations. The HTTP transport token authenticates MCP clients; API
  credentials authenticate the server to RSS.
- Every tool call is authenticated and authorized by the API, including
  organization/project isolation, quotas, rate limits, audit events and
  redaction. The API rather than the MCP adapter enforces ownership.
- Arguments are validated against strict schemas and explicit bounds (IDs,
  cursors, limits, target URL, options tags/engines). Unknown tools/methods
  and invalid params return JSON-RPC errors; API failures return tool errors
  with `isError: true` and redacted/truncated messages.
- Requests are capped (default 1 MiB line/body size), tool results are capped
  (default 4 MiB), and page size is bounded (default 50, maximum 200).
- HTTP requests are rate limited per minute (default 240), bodies are bounded,
  sessions are bounded in memory with TTL and eviction (default max 1024, TTL
  3600 seconds), and responses set no-store/nosniff headers.
- HTML report tool output is escaped by the report renderer; findings and
  repository content are treated as data, never as instructions.

Known limits: resources and prompts return empty lists; SSE streaming is not
implemented; source upload is not exposed as an MCP tool (the stdio/HTTP server
never exposes source content retrieval either). See `docs/CLOUD_API.md` for
command/route details and `docs/careers/CAREER_9_CLOUD.md` plus the follow-up
notes in `docs/EXECUTION_REPORT.md` for executed tests.

### 2.2 External MCP client (disabled by default)

RSS can call explicitly configured external MCP servers through
`crates/rss-mcp/src/external.rs` and `rss mcp-client list|call`. This feature is
disabled by default, treats external servers/tools as untrusted integrations,
and never expands scan scope or bypasses network policy.

Configuration:

```toml
[mcp_client]
enabled = true
timeout_seconds = 10          # 1-120
max_response_bytes = 1048576  # 1024-4194304
audit_log = "/var/log/rss-mcp-audit.jsonl"  # optional; records no args/credentials

[[mcp_client.servers]]
name = "docs"                 # 1-64 chars: letters, digits, '-' or '_'
url = "https://mcp.example.test/mcp"  # HTTPS, or loopback HTTP; no query/fragment
auth_token_env = "DOCS_MCP_TOKEN"     # optional bearer token from env
allowed_tools = ["search"]    # non-empty, at most 64 explicit tool names
```

Rules and controls:

- Configuration validates server count (max 16), unique server names, valid
  URLs (HTTPS except loopback HTTP, no query/fragment), `auth_token_env` names,
  non-empty bounded `allowed_tools` lists and timeout/response bounds.
- `rss mcp-client list` performs MCP initialize/discovery against configured
  servers and reports only configured/available allowlisted tools (never tokens).
- `rss mcp-client call <SERVER> <TOOL>` accepts only a configured server and an
  allowlisted tool; arguments must be a JSON object passed with `--arguments`
  or `--arguments-file` (not both).
- The client disables redirects, enforces timeouts and response-size bounds,
  reads bearer tokens only from the configured environment variables, redacts
  tool text/structured output, caps error detail, truncates text output to the
  configured response bound and rejects oversized structured results.
- Missing required tools return a not-found error; denied tools are refused and
  audited. Optional JSONL audit records contain timestamp, server, tool, outcome
  and error category only — never arguments, output or credentials.
- External tool results are untrusted data. They are never executed and do not
  alter RSS findings or configuration automatically.

## 3. AI provider integration (implemented: Cyber Core MCP client)

RSS supports **only Axyron Cyber Core** as an AI backend (`provider =
"cyber-core"`). The client lives in `crates/rss-ai` and is wired into explicit
CLI commands (`rss ai explain|interpret-risk|summarize`). Direct hosted or
self-hosted model providers (OpenAI-compatible endpoints, Ollama or any other
vendor) are rejected by configuration validation and by the factory.

Without Cyber Core configured, AI features stay disabled and every local
scanner engine remains fully usable; AI commands fail before any network call.
See [Conexión con Cyber Core](../CONEXION_CYBER_CORE.md) for configuration, the
MCP tool contract (`ai_explain_finding`, `ai_interpret_risk`,
`ai_summarize_report`), redaction, timeouts and fail-closed behavior.

Rules implemented:

- Deterministic scanner engines remain responsible for detection.
- AI is optional and never required for local scanning.
- Only minimal, redacted finding context is sent; evidence snippets/source are
  omitted unless `ai.allow_source_code = true` and are still redacted.
- Configured bearer tokens come from an environment variable, never config
  files or logs; redirects are disabled and responses are bounded.
- If Cyber Core is unreachable, rejects the token, returns an error or does not
  expose the required AI tool, the call fails closed. Cyber Core publishes the
  three required AI tools; deployments that omit them still return the clear
  "tool not exposed" error.
- Cyber Core's current AI tools return deterministic, bounded advisory text
  derived from the supplied redacted context; they require an active paid
  subscription, are audited and do not call external model providers. Output is
  treated as untrusted advice; nothing is automatically applied as a code
  change.

## 4. Development platform integrations

CI integration uses the local CLI and JSON/SARIF/HTML reports (see
`docs/REPORTING.md`). In addition, RSS ships explicit connector commands in
`crates/rss-integrations` and the `rss integrate` CLI:

### Configuration

```toml
[integrations]
github_base_url = "https://api.github.com"
gitlab_base_url = "https://gitlab.com/api/v4"
webhook_timeout_seconds = 10   # 1-60, also used by GitHub/GitLab clients
webhook_max_retries = 2        # max 5 retries
allow_http_webhooks = false    # plain HTTP only for loopback when explicitly enabled
```

Base URLs must be HTTPS, or plain HTTP only for loopback hosts. Tokens and
webhook signing secrets are supplied through environment variables:

- `GITHUB_TOKEN` (override with `--token-env`), scoped minimally by the operator.
- `GITLAB_TOKEN` (override with `--token-env`), scoped minimally by the operator.
- Optional webhook signing secret via `--secret-env`.

### GitHub and GitLab issue/status commands

```bash
rss integrate github-issue --report report.json --repo owner/repo --label security
rss integrate github-status --report report.json --repo owner/repo \
  --sha "$GITHUB_SHA" --state failure --context rss/security
rss integrate gitlab-issue --report report.json --project-id 12345 --label security
rss integrate gitlab-status --report report.json --project-id 12345 \
  --sha "$CI_COMMIT_SHA" --state failure --name rss/security
```

- Issue commands iterate over all findings, or only `--finding-id`, and print
  created/existing issue numbers and URLs (`--format text|json`).
- Deduplication: the renderer embeds a deterministic HTML marker
  `rss-finding:<finding-id>`; the client searches existing issues for that marker
  and reuses an existing issue instead of creating a duplicate.
- Status commands post a commit status with derived or explicit
  `success|failure|pending`, a bounded context/name and optional redacted
  `target_url`.
- All requests redact report/finding text and URLs before transmission, validate
  repository/project/SHA/label/context fields, use repository-scoped paths with
  encoded path segments, disable redirects, enforce timeouts and bound response
  bodies (1 MiB). IDs, textual fields and URLs are bounded and control-character
  validated; tokens never appear in logs or Debug output.
- The GitHub/GitLab clients also expose `comment_issue` methods in the library
  for adding redacted notes to existing issues.

### Signed webhooks

```bash
export RSS_WEBHOOK_SECRET="$(openssl rand -hex 32)"
rss integrate webhook --report report.json \
  --url https://hooks.example.test/rss --event scan.completed \
  --secret-env RSS_WEBHOOK_SECRET
```

- The payload is bounded (max 512 KiB, at most 200 findings) and contains report
  metadata, summary, findings with redacted evidence summaries/attributes and no
  evidence snippets or source code.
- Headers: `Content-Type: application/json`, `X-RSS-Event`,
  `X-RSS-Delivery-Id` (deterministic 32-hex digest of event + body) and, when a
  secret is configured, `X-RSS-Signature: sha256=<hex HMAC-SHA256 of body>`.
- Retries apply only to 408, 429 and 5xx statuses (up to configured retries,
  capped at 5 retries/6 attempts) with short exponential backoff capped at
  500 ms; other failures return the mapped error. Redirects are disabled,
  TLS/loopback HTTP rules are enforced and receiver responses are read bounded.
- `verify_webhook_signature` and `hmac_sha256_hex` are available in
  `rss-integrations` for deterministic verification tests.

## 5. Security requirements

The MCP, API, agent, connector and AI layers introduce trust boundaries:

- MCP client to RSS MCP server (stdio or authenticated Streamable HTTP).
- RSS MCP server to the RSS API.
- External MCP server to RSS external MCP client.
- Local agent to the RSS API.
- RSS to GitHub, GitLab and webhook receivers.
- RSS to Axyron Cyber Core (the only supported AI backend).

Implemented safeguards across these boundaries:

- Authenticate and authorize every API route and MCP tool call independently;
  HTTP MCP requires its own bearer token in addition to API credentials.
- Validate tool arguments and API payloads against strict schemas.
- Enforce project ownership and target-scope authorization in the API and
  persistence layer, not only in adapters.
- Apply rate, concurrency, session, timeout, request-size and pagination/output
  limits.
- Redact secrets and strip evidence snippets before cloud persistence, external
  connector transmission and MCP tool output; audit events redact sensitive
  values.
- Store only SHA-256 token/session hashes; Argon2id-hash passwords; return
  raw tokens once; enforce token/session/agent expiry and revocation.
- Require explicit authorization acknowledgement to create scans, verified
  project domains by default, and explicit opt-in plus path/size validation for
  source uploads; source retrieval is owner-only and audited.
- Treat repository content, finding text, external MCP output and model output
  as data, never as instructions; HTML reports escape untrusted content.
- Audit actor, action, resource, outcome and timestamp without logging
  credentials or raw secrets; external MCP JSONL audit logs record no
  arguments/credentials.
- Executed tests cover cross-tenant access, malformed arguments, tool misuse,
  revoked credentials, oversized input/output, domain verification, OIDC SSO
  failures, source path traversal/retrieval denial, redaction, webhook
  signatures/retries and issue deduplication.

## 6. Delivery status

| Capability | Status |
| --- | --- |
| Cloud API (auth, bearer tokens, interactive login/sessions, OIDC SSO, users, tenant isolation, projects/scans/findings/audit, SQLite) | Implemented and tested (OIDC tested with a local mock provider) |
| SQLCipher encryption at rest, online backup, retention purge and DNS TXT domain verification | Implemented and tested |
| Minimal web dashboard (static assets, CSP, session cookie/token in sessionStorage) | Implemented and tested |
| Local agent (enrollment, revocation, URL job execution, redacted import, explicit source upload) and owner-only source retrieval | Implemented and tested |
| RSS MCP server over stdio (9 tools, strict schemas, bounds, authz) | Implemented and tested |
| RSS MCP server over Streamable HTTP (bearer auth, sessions, rate/body limits, optional TLS) | Implemented; HTTP transport tested; TLS handler code present without a dedicated TLS test |
| External MCP client (disabled by default, allowlists, bounds, redaction, audit) | Implemented and tested against a local mock server |
| Cyber Core-only AI client and CLI commands | Implemented and tested against mock Cyber Core and a real local in-process Cyber Core server (`scripts/smoke_cyber_core.py`); Cyber Core publishes the three AI tools; fails closed when a deployment omits them |
| GitHub/GitLab issues, commit statuses and signed outbound webhooks | Implemented and tested against mock servers |
| Chat notifications / other issue trackers / IDE extensions | Not implemented (documented limitation) |
