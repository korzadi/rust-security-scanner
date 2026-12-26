# Rust Security Scanner (RSS)

**Rust Security Scanner** is a local-first security analysis platform built in
Rust for developers, software teams, consultancies and organizations. It
analyzes source code, dependencies, exposed secrets, web applications and APIs
with deterministic, bounded engines and optional centralized cloud management.

## Core capabilities

- **Secret detection:** documented credential patterns and entropy heuristics
  with centralized redaction and fingerprint-only evidence.
- **SCA:** Cargo and npm manifests/lockfiles, dependency inventory and OSV
  advisory matching with local cache/freshness reporting.
- **SAST:** deterministic rules for Rust, JavaScript/TypeScript and Python with
  explicit language and coverage limitations.
- **DAST (passive):** bounded GET-only checks against explicitly authorized
  URLs with network safety policy, DNS/redirect revalidation and TLS/header/
  cookie observations.
- **Reporting:** versioned JSON (`schema_version` `1.0.0`), SARIF 2.1.0 and
  standalone escaped HTML, plus finding filters and CI exit policy.
- **Cloud API and dashboard:** optional authenticated HTTP API with SQLite/
  SQLCipher persistence, organizations/projects, users and interactive
  sessions, optional OIDC SSO, scoped bearer tokens, DNS TXT domain
  verification, quotas, rate limiting, audit events, finding workflow statuses,
  encrypted online backups, retention purge, explicit source upload/retrieval
  and a minimal static web UI.
- **Local agent:** project-scoped enrollment/revocation, passive URL scan
  execution, redacted report import and explicit opt-in source upload.
- **MCP server and client:** local stdio JSON-RPC 2.0 server and optional
  authenticated Streamable HTTP transport (`/mcp`) exposing controlled,
  authorized scanner tools over the API; disabled-by-default external MCP
  client with explicit server/tool allowlists, bounds, redaction and audit.
- **Platform integrations:** GitHub and GitLab issue/commit-status clients with
  deduplication and explicit `rss integrate` commands, plus signed outbound
  webhooks (HMAC-SHA256, retries, redacted snippet-free payloads).
- **AI-assisted analysis:** optional explanations and summaries exclusively
  through Axyron Cyber Core MCP; no other AI provider is supported. AI is
  disabled by default, local scanning works fully without it, and missing Cyber
  Core AI tools in a deployment fail closed. Cyber Core publishes the three AI
  MCP tools with bounded advisory output. See
  [Conexión con Cyber Core](CONEXION_CYBER_CORE.md).

## Quick start

```bash
# Local-only scanning (no cloud, no AI required)
cargo run -p rss-cli -- scan . --format json
cargo run -p rss-cli -- discover . --format text
cargo run -p rss-cli -- web-scan https://example.test --confirm-authorized --format sarif

# Optional cloud API and dashboard (SQLCipher key optional unless --require-database-encryption)
export RSS_BOOTSTRAP_TOKEN="$(openssl rand -hex 32)"
export RSS_DB_ENCRYPTION_KEY="$(openssl rand -hex 32)"   # optional 64-hex SQLCipher key
rss serve --bind 127.0.0.1:8080 --database ./rss-cloud.sqlite3

# Optional local agent (owner token in RSS_API_TOKEN)
rss agent enroll --api-url http://127.0.0.1:8080 --project-id proj-... --name local-agent
rss agent run --state rss-agent.json --once
rss agent import ./repo --state rss-agent.json

# Optional MCP server over stdio or Streamable HTTP (scoped API token in RSS_API_TOKEN)
RSS_API_URL=http://127.0.0.1:8080 RSS_API_TOKEN=... rss mcp
RSS_MCP_HTTP_TOKEN=... rss mcp --http 127.0.0.1:9090

# Optional database administration and source retrieval
rss db backup --database ./rss-cloud.sqlite3 --output ./backup.sqlite3
rss db purge --database ./rss-cloud.sqlite3 --retention-days 30
rss source get scan-... --output ./retrieved-source   # owner token in RSS_API_TOKEN

# Optional platform integrations from a report
rss integrate github-issue --report report.json --repo owner/repo --label security
rss integrate webhook --report report.json --url https://hooks.example.test/rss

# Optional AI through Cyber Core (requires [ai] enabled = true)
rss scan . --format json > report.json
rss ai summarize report.json --format text
```

Install the CLI with `cargo install --path crates/rss-cli --locked`.

## Documentation

- [Product specification](docs/PRODUCT_SPEC.md)
- [System architecture](docs/ARCHITECTURE.md)
- [Security model](docs/SECURITY_MODEL.md)
- [CLI command contract](docs/CLI_CONTRACT.md)
- [Cloud API, local agent, dashboard and MCP server](docs/CLOUD_API.md)
- [MCP and platform integrations](docs/MCP_AND_INTEGRATIONS.md)
- [Conexión con Cyber Core](CONEXION_CYBER_CORE.md)
- [Reporting and CI integration](docs/REPORTING.md)
- [Development roadmap and implementation careers](docs/DEVELOPMENT_ROADMAP.md)
- [Execution report](docs/EXECUTION_REPORT.md)

## Project status

Implemented and verified in this repository: the local CLI (`config`,
`discover`, `scan`, `web-scan`), deterministic secrets/SCA/SAST/DAST engines,
JSON/SARIF/HTML reports and CI policy, optional cloud API with SQLite/SQLCipher
persistence, multi-user login/OIDC, domain verification, backups/retention and
dashboard, local agent, stdio and Streamable HTTP MCP server, disabled-by-default
external MCP client, GitHub/GitLab/signed-webhook connectors, and the Cyber
Core-only AI client/CLI integration. The workspace test suite (317 tests),
formatting, clippy (`-D warnings`), release build, clean installation smoke
tests and a local cross-service smoke test against a real Cyber Core server
fixture (`scripts/smoke_cyber_core.py`) pass; see `docs/EXECUTION_REPORT.md`
and `docs/careers/` for exact commands and evidence.

Known non-implemented items and untested paths are listed in the
documentation: PostgreSQL/multi-node replication, database key rotation, SAML
and chat/other-tracker connectors, MCP resources/prompts content and SSE
streaming, dedicated end-to-end TLS tests (TLS serving code exists), automated
RSS dependency advisory scanning via `cargo-audit`/`cargo-deny`, and live
production Cyber Core deployment credentials/validation (local cross-service
smoke testing is verified). Commercial validation
(interviews, pilots, paid commitments) is outside this technical repository. RSS
is an assessment tool: a clean scan does not prove that an application is
secure.

## License

To be determined before the first public release.
