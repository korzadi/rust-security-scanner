# Development Roadmap and Implementation Careers

## 1. Execution policy

Development is organized into complete implementation careers. Each career has a defined scope, deliverables, tests, and acceptance gate.

A career is not complete because code was generated or compilation succeeded. It is complete only after implementation, tests, integration, documentation, and verification evidence are available.

### Mandatory rules
- Work on the repository's existing default branch unless explicitly instructed otherwise.
- Do not create branches automatically.
- Do not create backups or duplicate repositories automatically.
- Do not modify unrelated projects.
- Do not commit credentials, tokens, private keys, customer data, or raw secrets.
- Do not add empty placeholder modules.
- Do not claim a feature is implemented when it is only mocked or stubbed.
- Do not disable or weaken tests to obtain a passing build.
- Do not introduce destructive or intrusive scanning features into the MVP.
- Record commands and results used for verification.
- Stop and report blockers rather than silently changing scope.

## 2. Career 0 — Repository baseline and requirements

### Objective
Inspect the repository and establish a trustworthy baseline before implementation.

### Tasks
1. Inspect current files, Git state, Rust toolchain, and existing workflows.
2. Read the current README and documentation.
3. Confirm repository default branch and existing conventions.
4. Record supported operating system and toolchain assumptions.
5. Convert product requirements into traceable acceptance criteria.
6. Identify licensing and dependency-policy decisions that remain open.
7. Confirm that no unrelated product or organization branding appears in project documentation or interfaces.

### Deliverables
- Baseline report.
- Requirements traceability table.
- Initial risk register.
- Confirmed repository conventions.

### Acceptance gate
- No existing user work is overwritten.
- Requirements are testable and unambiguous.
- Open decisions are explicitly recorded.

## 3. Career 1 — Workspace and engineering foundation

### Objective
Create the smallest maintainable Rust workspace and establish quality gates.

### Tasks
1. Create the workspace manifest and application entry point.
2. Define module boundaries based on actual MVP needs.
3. Configure formatting and linting.
4. Add structured error types and logging with redaction hooks.
5. Establish configuration parsing and validation.
6. Add unit and integration test conventions.
7. Add CI for formatting, linting, tests, and build.
8. Document local development commands.

### Deliverables
- Compiling Rust workspace.
- Minimal CLI skeleton with useful help and version output.
- CI workflow.
- Engineering contribution guide.

### Acceptance gate
- Clean checkout builds.
- Formatting and lint checks pass.
- Tests execute and include real assertions.
- No placeholder success paths.

## 4. Career 2 — Core scan model and orchestration

### Objective
Define stable scan, finding, rule, and report contracts.

### Tasks
1. Define scan request and scan context types.
2. Define finding schema with severity and confidence separated.
3. Define rule metadata and rule-set versioning.
4. Implement bounded execution, cancellation, and timeout primitives.
5. Implement normalized diagnostics and error categories.
6. Add schema compatibility tests and serialization tests.
7. Add deterministic fixtures.

### Deliverables
- Core domain model.
- Scan orchestration primitives.
- Versioned finding schema.
- Test fixtures.

### Acceptance gate
- Invalid inputs are rejected safely.
- Serialization is stable and tested.
- Cancellation and resource limits have tests.
- No scanner-specific false claims.

## 5. Career 3 — CLI and local repository discovery

### Objective
Provide a useful local command-line workflow.

### Tasks
1. Implement command parsing and help.
2. Validate scan paths and permissions.
3. Discover supported source files, manifests, and lockfiles.
4. Enforce file count, size, depth, and symlink policies.
5. Implement JSON output and meaningful exit codes.
6. Add progress and diagnostic output without leaking secrets.
7. Test on clean temporary repositories and hostile fixtures.

### Deliverables
- Installable development CLI.
- Repository discovery engine.
- Documented command contract.

### Acceptance gate
- CLI can inspect a fixture repository end to end.
- Path traversal and symlink tests pass.
- Unsupported files and languages are reported honestly.
- Exit codes are stable and documented.

## 6. Career 4 — Secret detection engine

### Objective
Detect a carefully selected set of exposed secrets while preventing secret disclosure.

### Tasks
1. Define rule metadata and supported credential patterns.
2. Implement deterministic pattern matching.
3. Add optional high-confidence entropy heuristics with documented thresholds.
4. Add exclusion configuration and warnings.
5. Implement redaction before any output or persistence.
6. Add positive, negative, and redaction fixtures.
7. Measure false positives on a representative fixture set.

### Deliverables
- Secret detection engine.
- Rule documentation.
- Redaction tests and evaluation report.

### Acceptance gate
- Every released rule has positive and negative tests.
- Synthetic secrets never appear in raw form in terminal output, logs, or reports.
- False-positive limitations are documented.

## 7. Career 5 — Dependency analysis (SCA)

### Objective
Identify supported dependencies and match them to known advisories.

### Tasks
1. Select initial ecosystems based on customer evidence and implementation feasibility.
2. Parse supported manifests and lockfiles safely.
3. Build direct and transitive dependency inventory where supported.
4. Integrate a documented vulnerability data source.
5. Cache advisory data with freshness metadata.
6. Handle unavailable or stale data explicitly.
7. Include affected ranges and remediation guidance.
8. Review data-source and dependency licenses.

### Deliverables
- SCA engine for explicitly supported ecosystems.
- Dependency inventory output.
- Advisory matching tests.
- Data-source documentation.

### Acceptance gate
- Known vulnerable fixtures are detected.
- Non-vulnerable fixtures do not trigger incorrect matches.
- Data freshness and source are visible.
- Unsupported ecosystems are not silently treated as clean.

## 8. Career 6 — Initial SAST rules

### Objective
Deliver a narrow set of reliable static checks.

### Tasks
1. Select a small initial language and rule scope.
2. Define rules from documented weakness patterns.
3. Implement parsers or safe syntax-aware approaches where needed.
4. Provide file and line evidence.
5. Add positive and negative fixtures for every rule.
6. Document coverage gaps and confidence.
7. Evaluate results against an independent fixture set.

### Deliverables
- Initial SAST engine.
- Rule catalogue.
- Detection evaluation report.

### Acceptance gate
- Every shipped rule has positive and negative tests.
- Findings are traceable to source locations.
- No unsupported language is represented as fully covered.

## 9. Career 7 — Passive web and API assessment

### Objective
Implement bounded, non-destructive checks against explicitly authorized targets.

### Tasks
1. Define target input and authorization acknowledgement.
2. Validate schemes, hostnames, ports, and resolved addresses.
3. Block prohibited IPv4 and IPv6 ranges in cloud mode.
4. Revalidate DNS and every redirect destination.
5. Implement strict timeout, response-size, redirect, and concurrency limits.
6. Check selected TLS, HTTP header, and cookie properties.
7. Store only necessary evidence and redact sensitive response data.
8. Add SSRF, redirect, and DNS-rebinding tests.

### Deliverables
- Passive DAST engine.
- Network safety policy.
- Authorized test lab and test report.

### Acceptance gate
- Prohibited destinations are blocked.
- Redirects cannot bypass target policy.
- No intrusive or state-changing tests are performed.
- Resource limits are enforced and tested.

## 10. Career 8 — Reporting and CI integration

### Objective
Make findings actionable and integrate scans into development workflows.

### Tasks
1. Implement canonical JSON output.
2. Implement SARIF export and validate generated documents.
3. Implement HTML report generation with safe escaping.
4. Add filters by severity, category, and status.
5. Define CI exit-code policy and threshold configuration.
6. Add sample CI configuration and usage documentation.
7. Test reports against malicious filenames and content.

### Deliverables
- JSON, SARIF, and HTML exporters.
- CI examples.
- Report validation suite.

### Acceptance gate
- Outputs validate against their formats.
- HTML safely escapes untrusted content.
- Reports redact secrets.
- CI exit behavior matches documentation.

## 11. Career 9 — Cloud API, agent, and multi-tenant management

### Objective
Add optional centralized management without compromising local-first operation.

### Tasks
1. Define versioned API schemas.
2. Implement authentication and organization membership.
3. Implement projects and scan-job lifecycle.
4. Implement tenant-scoped persistence.
5. Implement authorization checks in every resource path.
6. Add quotas, pagination, request limits, and audit events.
7. Implement agent enrollment with narrowly scoped credentials.
8. Submit redacted findings and metadata by default.
9. Make source upload a separate explicit opt-in.
10. Test cross-tenant access, credential handling, and abuse limits.

### Deliverables
- Authenticated API.
- Local agent.
- Cloud persistence.
- Minimal project and findings interface.
- Isolation and API security test report.

### Acceptance gate
- Cross-tenant tests pass.
- No unauthenticated access to customer resources.
- Agent credentials can be revoked and scoped.
- Local scanning remains functional without cloud.
- Source code is not uploaded by default.

## 12. Career 10 — Hardening, packaging, and pilot release

### Objective
Prepare an externally testable release.

### Tasks
1. Run complete unit, integration, regression, and security suites.
2. Audit dependencies and licenses.
3. Test clean installation and removal.
4. Build release artifacts for documented target platforms.
5. Generate checksums and release notes.
6. Verify upgrade and configuration behavior.
7. Review privacy, security, and limitation documentation.
8. Perform independent code and security review.
9. Prepare pilot onboarding and feedback collection.
10. Record unresolved risks and release decision.

### Deliverables
- Candidate release artifacts.
- Installation and user documentation.
- Security review report.
- Pilot onboarding guide.
- Release checklist and known-issues list.

### Acceptance gate
- No unresolved release-blocking security defects.
- All critical tests pass.
- Clean installation and end-to-end scan succeed.
- Documentation matches actual behavior.
- Pilot users can complete the documented workflow.

## 13. Career completion report template

Each career must finish with a report containing:

- Career number and title.
- Scope completed.
- Files and modules changed.
- Design decisions.
- Tests executed, with exact commands.
- Test results and relevant logs.
- Security checks performed.
- Known limitations and unresolved defects.
- Documentation updated.
- Commit identifier.
- Explicit acceptance-gate result: passed, failed, or blocked.

Do not report a percentage as complete unless implementation, tests, integration, and verification for the measured scope are all complete.

## 14. Commercial validation gates

Technical completion does not establish market demand.

### Gate A — Problem validation
- Identify 20 relevant prospects.
- Complete at least 10 problem interviews.
- Document current workflows, pain, alternatives, and buying authority.

### Gate B — Pilot validation
- Recruit 3–5 pilot teams.
- Observe at least two teams using the product in a real workflow.
- Measure findings usefulness, false positives, setup friction, and repeat usage.

### Gate C — Payment validation
- Obtain at least one concrete paid commitment for a defined capability.
- If users value the product but will not pay, revisit segment, packaging, and value proposition before expanding scope.

## 15. Initial release decision

The first external pilot must prioritize the local CLI and reliable repository scanning. Cloud management is introduced only after the core finding model and local execution are stable. Passive web checks must not be exposed as safe until the network security gate passes.
