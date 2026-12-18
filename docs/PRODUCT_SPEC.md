# Product Specification

## 1. Product identity

**Name:** Rust Security Scanner  
**Abbreviation:** RSS  
**Category:** Software security analysis platform  
**Primary users:** Independent developers, software teams, consultancies, and organizations  
**Execution model:** Local-first with optional cloud management  
**Analysis scope:** Source repositories, dependencies, exposed secrets, web applications, and APIs

## 2. Product mission

Help software builders identify, understand, prioritize, and track security weaknesses through reproducible analysis and actionable evidence.

RSS is an assessment tool. It must not claim that a scan proves an application is secure or that it detects every vulnerability.

## 3. Product principles

- Local-first: core local analysis must not require a cloud account.
- Privacy by default: source code is not uploaded unless a user explicitly enables and authorizes it.
- Evidence-driven: every finding must include enough context to reproduce or investigate it.
- Explainable: findings include rationale, severity, confidence, and remediation guidance.
- Safe execution: analyzers operate with resource limits and least privilege.
- Modular: analysis engines can be developed and tested independently.
- Interoperable: machine-readable output and CI integration are first-class requirements.
- Honest status: unsupported checks and incomplete coverage must be disclosed.

## 4. User profiles and jobs to be done

### Independent developers
Need to inspect a repository before committing or releasing software, without setting up a complex security platform.

### Small development teams
Need repeatable checks in pull requests and a shared view of findings across projects.

### Consultancies
Need authorized assessments and exportable evidence suitable for client reports.

### Organizations
Need centralized project management, access controls, audit history, and configurable policies.

### Application operators
Need low-impact checks of web applications and APIs they own or are authorized to assess.

## 5. Functional scope

### 5.1 Static application security testing (SAST)
- Initial release supports a deliberately limited set of deterministic rules.
- Each rule has a stable identifier, description, severity rationale, confidence, and remediation.
- Findings identify file and line where available.
- Every rule must have positive and negative fixtures.
- Unsupported languages and constructs must be reported as coverage limitations.

### 5.2 Software composition analysis (SCA)
- Detect supported package manifests and lockfiles.
- Build a dependency inventory, including direct and transitive dependencies where the ecosystem permits.
- Match package versions against a documented vulnerability data source.
- Record source, advisory identifier, affected version range, and remediation version where available.
- Clearly report stale or unavailable vulnerability data.
- Review dependency licenses without presenting automated classification as legal advice.

### 5.3 Secret detection
- Detect a documented initial set of credential patterns and high-confidence entropy candidates.
- Never print full secret values in terminal output, logs, telemetry, or reports.
- Support configurable exclusions with visible warnings.
- Include fixtures for valid detections and benign lookalikes.

### 5.4 Web and API assessment (passive MVP)
- Accept explicitly supplied target URLs.
- Inspect TLS certificate validity and selected HTTP security headers.
- Inspect cookie security attributes when observable.
- Record redirects and endpoint responses within strict limits.
- Do not perform exploitation, brute force, denial-of-service, intrusive fuzzing, or authenticated destructive actions.
- Reject prohibited network destinations and revalidate destinations after redirects and DNS changes.

### 5.5 Reporting
- JSON is the canonical internal interchange representation.
- Export SARIF for compatible development tooling.
- Export a self-contained HTML report.
- Include scan metadata, engine version, rule-set version, timestamps, target scope, findings, and limitations.
- Support redaction of sensitive evidence.

### 5.6 Local execution
- Provide a CLI for supported Linux environments initially.
- Run local repository checks without cloud connectivity.
- Store local history in SQLite only when history is enabled.
- Provide explicit output and exit-code semantics for CI.

### 5.7 Cloud execution and management
- Provide authenticated API access to projects, scan jobs, status, and findings.
- Support a local agent that submits approved metadata and redacted findings.
- Source upload must be a separate explicit opt-in and is not required for MVP functionality.
- Enforce organization-level isolation and quotas.
- Cloud DAST targets must be verified as authorized and protected against SSRF.

## 6. MVP boundary

### Included
- Linux CLI.
- Repository discovery and scanning.
- Initial SCA, secret detection, and SAST rule sets.
- Passive web/API checks.
- JSON, SARIF, and HTML reports.
- Local operation without cloud dependency.
- Cloud API skeleton with authentication, projects, scan-job lifecycle, and findings.
- Local agent with explicit configuration and redaction.
- Minimal web interface for project and scan visibility.
- Security controls and automated tests for all implemented paths.

### Excluded
- Automated exploitation or penetration testing.
- Brute force, denial-of-service, and mass internet scanning.
- Broad language coverage without tested rules.
- Full authenticated DAST.
- Automatic remediation or code modification.
- Mandatory generative AI.
- Multi-region high availability.
- Enterprise SSO and advanced compliance claims.
- Unlimited hosted scanning.

## 7. Finding data contract

Every finding must support these fields:

- `id`: stable finding identifier.
- `rule_id`: stable rule identifier.
- `category`: `sast`, `sca`, `secret`, or `dast`.
- `severity`: `critical`, `high`, `medium`, `low`, or `informational`.
- `confidence`: `high`, `medium`, or `low`.
- `title` and `description`.
- `location`: file/line or URL/endpoint, as applicable.
- `evidence`: redacted evidence sufficient for investigation.
- `remediation`: practical corrective guidance.
- `references`: advisory or documentation references, when available.
- `status`: `new`, `confirmed`, `accepted`, or `resolved`.
- `first_seen` and `last_seen`.
- `engine_version` and `rule_version`.

Severity and confidence are separate dimensions and must never be conflated.

## 8. Non-functional requirements

- Predictable resource usage with configurable limits.
- Cancellation and timeout support for long-running jobs.
- Structured logs with secret redaction.
- Stable, versioned output schemas.
- Deterministic results where inputs and rule data are unchanged.
- Graceful handling of malformed or hostile input.
- Clear errors and actionable diagnostics.
- Accessibility and usability for terminal and web interfaces.
- Documented platform support and performance test environment.

## 9. Commercial assumptions to validate

Potential editions:
- Community: local core capabilities and basic reports.
- Pro: advanced rules, workflow automation, and richer reporting.
- Team: shared projects, collaboration, policies, and centralized history.
- Enterprise: private deployment, administrative controls, audit capabilities, and support.

These are hypotheses, not final pricing or commitments. Pricing and feature boundaries must be validated with prospective users before implementation of paid-only infrastructure.

## 10. MVP release gate

The MVP is eligible for external pilot only when:
- Installation succeeds on a clean supported Linux environment.
- Each released detection rule has positive and negative tests.
- Reports are valid and redact secrets.
- Local scans work without cloud connectivity.
- Cloud tenant isolation tests pass.
- SSRF and redirect protections pass dedicated tests.
- Documentation explains limitations and authorization requirements.
- No unresolved critical security defect is known in the release scope.
