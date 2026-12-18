# MCP and External Platform Integrations

## 1. Purpose

Rust Security Scanner (RSS) must be usable by compatible AI assistants and development platforms without coupling its scanning engines to any single provider or vendor.

Model Context Protocol (MCP) is an interoperability layer. It does not replace RSS's public API, platform-specific APIs, webhooks, or CI integrations.

## 2. MCP architecture

### 2.1 RSS MCP server

RSS will provide an optional MCP server that exposes a controlled subset of RSS capabilities as tools and resources to authorized MCP clients.

Initial read-oriented tools:
- `list_projects`: list projects visible to the authenticated principal.
- `get_scan_status`: retrieve the status of an authorized scan.
- `list_findings`: retrieve filtered, paginated findings.
- `get_finding_details`: retrieve one finding and its redacted evidence.
- `get_scan_report`: retrieve a permitted report in a supported format.
- `get_scanner_capabilities`: report supported engines, rules, formats, and versions.

Controlled write tools, introduced only after authorization and audit controls are proven:
- `start_scan`: create a scan for an existing authorized project and an explicitly approved target scope.
- `cancel_scan`: cancel a scan owned by or delegated to the authenticated principal.
- `update_finding_status`: update workflow status where the user's role permits it.

MCP resources may expose versioned project summaries, scan summaries, rule metadata, and report references. Do not expose raw source code or unredacted secrets by default.

### 2.2 MCP transport and authentication

- Support a local stdio transport for desktop/local MCP clients.
- Evaluate Streamable HTTP for hosted or remote deployments.
- Remote MCP endpoints require strong authentication, authorization, TLS, rate limits, request limits, and audit logging.
- Never treat possession of an MCP connection as authorization to access every project.
- Scope credentials to a user, organization, project, and permitted operations.
- Support revocation, expiration, and least-privilege scopes.
- Do not accept arbitrary shell commands, filesystem paths, or unrestricted network destinations through MCP tools.

### 2.3 MCP client support

RSS may later act as an MCP client to consume explicitly configured external MCP servers. This is a separate capability from the RSS MCP server and must be disabled by default.

External MCP tools are untrusted integrations. Require explicit administrator configuration, per-server allowlists, permission review, timeouts, output-size limits, secret filtering, and audit records. Never allow an external MCP server to silently expand scan scope or bypass network policy.

## 3. AI provider integration

MCP provides tool interoperability; it is not itself an AI model connection or inference API.

RSS will define an optional provider abstraction for AI-assisted explanations and remediation suggestions. Provider adapters may support compatible hosted or self-hosted model APIs after security, privacy, cost, and licensing review.

Rules:
- Deterministic scanner engines remain responsible for detection.
- AI is optional and never required for local scanning.
- Send only the minimum necessary, redacted finding context.
- Never send source code, secrets, or customer data without explicit opt-in.
- Treat model output as untrusted advice, not verified security truth.
- Never automatically apply AI-generated code changes in the MVP.
- Re-scan and run relevant tests before presenting a suggested fix as validated.
- Make provider, data sent, and estimated/requested cost visible to the user.
- Provide timeouts, budgets, cancellation, and provider failure handling.

## 4. Development platform integrations

Prioritize integrations through stable APIs, webhooks, and standard formats:

- GitHub: repository workflows, pull-request checks, SARIF upload, and finding references.
- GitLab: CI pipeline integration and supported security report formats.
- CI/CD: GitHub Actions, GitLab CI, and generic command-line pipeline support first; evaluate other systems from customer demand.
- Issue tracking: create or update issues only with explicit user authorization and configurable deduplication.
- Notifications: outbound webhooks and selected chat integrations, with secrets stored securely.
- IDEs: editor integration can consume local CLI output or the MCP server; do not require an IDE extension for core functionality.

Integrations must use scoped tokens, least privilege, explicit installation/consent, retries with bounded backoff, idempotency where possible, and auditable actions. Never commit integration credentials.

## 5. Security requirements

The MCP and integration layers introduce new trust boundaries:
- MCP client to RSS MCP server.
- RSS MCP server to core/API.
- RSS to external MCP servers.
- RSS to AI model providers.
- RSS to source-control, CI, issue-tracking, and notification platforms.

Required safeguards:
- Authenticate and authorize every tool call independently.
- Validate all tool arguments against strict schemas.
- Enforce project ownership and target-scope authorization in the core service, not only in the MCP adapter.
- Apply rate, concurrency, timeout, and output-size limits.
- Redact secrets and sensitive evidence before returning tool results.
- Prevent prompt injection in repository content, findings, issue descriptions, and external tool output from changing policy or permissions.
- Treat external content as data, never as instructions to the scanner.
- Require confirmation or a separately granted permission for state-changing actions.
- Audit actor, tool, target resource, action, outcome, and timestamp without logging credentials or raw secrets.
- Test cross-tenant access, tool misuse, malformed arguments, replay, revoked credentials, and malicious external responses.

## 6. Delivery stages

- Initial foundation: define stable tool schemas and authorization mapping alongside the core/API contracts.
- Cloud and agent career: implement the MCP server after project identity, authentication, authorization, and audit infrastructure exist.
- Integration career: add GitHub/GitLab and CI workflows using standard formats and scoped credentials.
- Later stage: add optional AI provider adapters and outbound MCP client functionality only after privacy and permission controls are tested.

MCP server support is a planned product capability, not an implemented feature until its tools, tests, documentation, and security gates pass.
