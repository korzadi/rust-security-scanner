# Security Model

## 1. Security objectives

RSS processes potentially hostile source trees, package metadata, archives, HTTP responses, and cloud requests. The scanner itself must be designed as a security-sensitive application.

Objectives:
- Protect the host running local scans.
- Prevent cross-organization data access.
- Prevent the cloud service from reaching prohibited network destinations.
- Minimize exposure of secrets and customer source code.
- Keep scan execution bounded and auditable.
- Make authorization and scan scope explicit.

## 2. Trust boundaries

1. Local user and local filesystem.
2. Untrusted repository content and package metadata.
3. Scanner engines and any external analyzer processes.
4. Remote web/API targets.
5. Local agent and cloud API.
6. Cloud worker and storage.
7. Organization and tenant boundaries.
8. External vulnerability and package data sources.

Treat repository content, archive entries, manifests, filenames, source comments, HTTP responses, and remote metadata as untrusted input.

## 3. Threats and required mitigations

### Malicious repository content
Threats include path traversal, symlink escape, oversized files, deeply nested archives, parser bugs, and resource exhaustion.

Required controls:
- Canonicalize and validate paths.
- Prevent traversal outside the scan root.
- Define symlink policy and test it.
- Enforce file count, file size, nesting, and total-byte limits.
- Enforce timeouts and cancellation.
- Avoid executing project scripts during analysis.
- Isolate external analyzers where possible.

### Secret leakage
Threats include secrets in terminal output, reports, logs, crash reports, and cloud submissions.

Required controls:
- Central redaction before serialization and logging.
- Never store full secret values by default.
- Use fingerprints or partial masked values for correlation.
- Test redaction with synthetic credentials.
- Do not include raw secrets in telemetry.

### SSRF and unsafe web targets
Threats include loopback access, private network access, link-local services, cloud metadata endpoints, DNS rebinding, redirects to prohibited destinations, and alternate IP representations.

Required controls:
- Explicit target scope.
- Resolve and classify all destination addresses.
- Block loopback, private, link-local, multicast, reserved, and metadata ranges unless a separately authorized local mode explicitly permits them.
- Revalidate DNS and every redirect destination.
- Prevent redirects from bypassing policy.
- Restrict schemes to supported HTTP/HTTPS.
- Set strict timeouts, response-size limits, redirect limits, and per-host concurrency.
- Do not expose a generic fetch or proxy endpoint.

### Cloud tenant isolation
Threats include insecure direct object references, weak authorization, cross-tenant query errors, and leaked report URLs.

Required controls:
- Derive tenant identity from authenticated membership.
- Apply authorization in service and data-access layers.
- Use unguessable identifiers as defense in depth, not as authorization.
- Test cross-tenant access for every resource type.
- Restrict report download access and expiration.
- Audit sensitive administrative operations.

### API abuse
Required controls:
- Authentication and authorization.
- Rate and concurrency limits.
- Request-size and pagination limits.
- Input schema validation.
- Secure session/token handling.
- Safe error responses.
- Audit events for sensitive actions.

### Supply-chain compromise
Required controls:
- Review dependency licenses and maintenance.
- Audit dependency advisories.
- Pin application dependencies.
- Review build and release workflows.
- Protect release credentials.
- Produce checksums for release artifacts.
- Sign artifacts when signing infrastructure is available.

## 4. Safe scanning policy

MVP web analysis is passive and non-destructive. It must not:
- Exploit vulnerabilities.
- Guess or brute-force credentials.
- Perform denial-of-service or stress testing.
- Crawl without scope and limits.
- Modify target state.
- Scan arbitrary third-party targets without authorization.

The user is responsible for obtaining authorization. Product documentation and UI must explain this requirement.

## 5. Privacy and data handling

- Local scanning is the default.
- Source upload is disabled by default.
- Cloud submissions contain only necessary metadata and redacted findings by default.
- Explain what is collected before enabling cloud features.
- Do not collect source code, secrets, or target contents for analytics.
- Define retention, export, and deletion policies.
- Encrypt network traffic.
- Protect stored credentials using an appropriate secret-management mechanism.
- Avoid logging tokens, passwords, private keys, or full secret values.

## 6. Security testing requirements

Dedicated tests must cover:
- Path traversal and symlink escapes.
- Oversized and malformed files.
- Archive bombs and deep nesting.
- Secret redaction across all output paths.
- SSRF against IPv4 and IPv6 prohibited ranges.
- Redirect and DNS-rebinding policy.
- Cross-tenant access attempts.
- Authentication and authorization failures.
- Rate limits and cancellation.
- Malformed API payloads.
- Dependency and build workflow risks.

A security test that has not been executed must not be reported as passed.

## 7. Vulnerability handling

Provide a documented channel for private vulnerability reports. Acknowledge reports, assess impact, prepare fixes, and publish advisories when appropriate. Do not require reporters to disclose exploitable details publicly before a fix is available.

## 8. Release blocking conditions

Block a release when:
- A known critical vulnerability in the product remains unmitigated.
- Tenant isolation tests fail.
- Secret redaction tests fail.
- SSRF protections can be bypassed in supported cloud scanning paths.
- A release artifact contains credentials or customer data.
- Security-relevant behavior is undocumented or materially misrepresented.

## 9. Implemented controls in the current release

Verified controls in addition to the requirements above:

- **Cloud API and persistence**: bearer tokens and interactive session tokens
  are stored only as SHA-256 hashes; Argon2id hashes passwords; organizations
  and project scopes are enforced in every SQLite query and handler; raw
  tokens/session cookies are returned once or set HttpOnly/`SameSite=Lax`;
  token, session and agent revocation/expiry are checked on each request.
  Cross-tenant resource lookups return `404`; same-organization out-of-scope
  operations return `403`. Optional SQLCipher encryption at rest uses a
  64-hex key from an environment variable; backups preserve encryption; online
  backup/retention administration is bounded and tested. See
  `docs/CLOUD_API.md`.
- **Interactive users and SSO**: owner-only user creation/disable, cannot
  disable the caller's own interactive account, disabling revokes sessions,
  login attempts are rate limited per email, and optional OIDC SSO uses
  authorization code + PKCE S256, discovery, JWKS, RS256-only ID tokens,
  issuer/audience/expiry/nonce validation, verified-email requirement and
  allowed-domain restrictions; SSO failure paths are tested with a mock
  provider.
- **Domain ownership and source protection**: URL scans require project domains
  verified by DNS TXT records by default (exact/subdomain host matching, bounded
  UDP DNS client, optional resolver override, audit events). Source uploads are
  disabled by default and require explicit CLI/server opt-in, bounded
  files/characters and path validation; source retrieval requires an owner token
  in scope, refuses unsafe paths/symlink overwrites and is audited without
  content. See `docs/CLOUD_API.md`.
- **API abuse limits**: request body limit, report finding/size caps, source
  upload file/character caps and path validation, project/agent/active-scan
  quotas, bounded pagination cursors, per-token fixed-window rate limits, strict
  JSON/query schemas (`deny_unknown_fields`) and stable error envelopes without
  internal details. Administrative, auth, domain, source and scan lifecycle
  actions write audit events with redacted fields.
- **Agent**: project-scoped agent credentials, explicit revocation and
  self-revocation, secure state files (`0600` on Unix, refused if group/other
  accessible), redacted report submission, server-side snippet stripping,
  network safety policy applied locally to URL jobs, and source upload disabled
  unless explicitly opted in at both CLI/agent and API levels. Local scanning
  does not require the API.
- **MCP server and client**: server supports local stdio and optional
  authenticated Streamable HTTP with bearer auth, bounded session state,
  rate/body limits and optional TLS. Credentials come only from environment
  variables, never tool arguments; strict tool schemas and bounds; API-enforced
  authorization and audit; bounded request/response sizes; tool errors and
  outputs redacted; HTML output escaped; source upload/filesystem/shell
  operations not exposed. The external MCP client is disabled by default,
  requires explicit server URLs and tool allowlists, disables redirects,
  enforces timeouts/response bounds, redacts output, records argument-free
  audit events and treats external servers as untrusted.
- **Platform connectors**: GitHub/GitLab issue and commit-status clients and
  signed webhooks validate base URLs (HTTPS except explicit loopback HTTP),
  read tokens/secrets only from environment variables, disable redirects,
  bound responses/payloads, redact report data before transmission, omit
  evidence snippets from webhooks, deduplicate issues with deterministic
  markers and use HMAC-SHA256 signatures with bounded retries. See
  `docs/MCP_AND_INTEGRATIONS.md`.
- **Cyber Core AI**: exclusive provider validation, opt-in only, HTTPS except
  loopback HTTP, token from environment only, redirects disabled, bounded
  responses/inputs, redaction before transmission, snippets only with
  `allow_source_code = true`, and fail-closed behavior when a Cyber Core
  deployment does not expose required AI tools. Cyber Core now publishes the
  three required tools with paid-entitlement checks, audit and deterministic
  bounded advisory output; RSS still treats all output as untrusted advice. AI
  is never used for local scanning or required for detection. See
  `CONEXION_CYBER_CORE.md`.
- **Not implemented / verified limitations**: PostgreSQL or multi-node
  replication, database key rotation/rekeying, SAML, MCP resources/prompts
  content and server-initiated SSE streams, chat notifications/other issue
  trackers/IDE extensions, dedicated automated TLS integration tests for the
  new HTTPS listeners (TLS loading/serving code exists; certificate/key
  permission checks are implemented but not exercised by an end-to-end TLS
  test), and automated dependency-vulnerability scanning of RSS dependencies
  via `cargo audit`/`cargo deny`.
