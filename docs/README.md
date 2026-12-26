# Documentation

This directory contains the product specification, architecture, security requirements, and implementation roadmap for Rust Security Scanner (RSS).

## Documents

- [Product specification](PRODUCT_SPEC.md) — goals, users, scope, capabilities, and MVP boundaries.
- [Architecture](ARCHITECTURE.md) — components, execution modes, interfaces, data flow, and technology choices.
- [Security model](SECURITY_MODEL.md) — threat model, trust boundaries, privacy, and mandatory safeguards.
- [MCP and platform integrations](MCP_AND_INTEGRATIONS.md) — MCP server/client boundaries, Cyber Core-exclusive AI integration, platform connectors, and security controls.
- [Conexión con Cyber Core](../CONEXION_CYBER_CORE.md) — exclusive Cyber Core MCP client contract, configuration, redaction and fail-closed behavior.
- [Development roadmap](DEVELOPMENT_ROADMAP.md) — implementation careers, deliverables, dependencies, and acceptance gates.
- [CLI command contract](CLI_CONTRACT.md) — stable commands, output schema, limits, safety policy, and exit codes.
- [Cloud API, local agent, dashboard and MCP server](CLOUD_API.md) — API routes, auth/scopes, quotas/audit, agent workflow, source opt-in, MCP tools and security verification.
- [Architecture decision records](adr/) — recorded design decisions and trade-offs.
- [Secret detection rules](SECRET_RULES.md) — rule catalogue, entropy thresholds, exclusion behavior, evaluation results and limitations.
- [SCA engine](SCA_ENGINE.md) — supported ecosystems, OSV integration, cache/freshness, matching, remediation, license review and limitations.
- [SAST rules](SAST_RULES.md) — rule catalogue, language-aware lexer behavior, findings/evidence fields, diagnostics, evaluation results and limitations.
- [DAST engine](DAST_ENGINE.md) — passive web/API checks, network safety policy, rule catalogue, configuration, evaluation results and limitations.
- [Reporting and CI integration](REPORTING.md) — JSON/SARIF/HTML reports, finding filters, CI exit policy and pipeline examples.

## Project-wide rules

1. The product name is **Rust Security Scanner (RSS)**. Project documentation and product interfaces must not reference unrelated brands or organizations.
2. Local scanning must remain useful without a cloud account.
3. Cloud features are optional and must not silently receive source code.
4. Web/API scanning must be authorized, bounded, and non-destructive in the MVP.
5. A career is complete only when its acceptance criteria and verification evidence are recorded.
6. Do not claim support for a scanner, format, integration, or security control until it is implemented and tested.
7. Do not add dependencies without reviewing maintenance status, license, security posture, and necessity.
8. Do not commit credentials, customer data, generated secrets, or private scan artifacts.
9. AI features are exclusive to Axyron Cyber Core. Do not add other AI provider adapters, and local scanning must remain fully functional without AI or Cyber Core configured.

The roadmap is sequential by default. Later careers may be reordered only when a documented dependency or customer-validation result justifies the change.
