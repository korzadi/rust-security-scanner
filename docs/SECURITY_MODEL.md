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
