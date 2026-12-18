# Rust Security Scanner (RSS)

**Rust Security Scanner** is a security analysis platform built in Rust for developers, software teams, consultancies, and organizations. It is designed to identify and explain security risks across source code, software dependencies, exposed secrets, web applications, and APIs.

The platform combines local scanning with optional centralized cloud management. Local analysis is designed to remain useful without a cloud account, while cloud features provide project coordination, shared results, and administration.

## Core capabilities

- **SAST:** Static application security testing.
- **SCA:** Dependency inventory and known-vulnerability matching.
- **Secret detection:** Identification of exposed credentials and sensitive values, with redaction.
- **DAST:** Passive, bounded security checks for explicitly authorized web applications and APIs.
- **Local scanning:** Run supported analyses without requiring cloud connectivity.
- **Cloud management:** Centralized projects, scan jobs, and findings.
- **MCP integration:** Planned MCP server for compatible AI assistants and clients to access authorized scanner tools and findings.
- **AI-assisted analysis:** Optional provider adapters for explanations and remediation suggestions; AI does not replace deterministic detection.
- **Platform integrations:** Planned GitHub, GitLab, CI/CD, issue-tracking, and webhook integrations using scoped permissions.
- **Reporting:** Actionable findings in JSON, SARIF, and HTML formats.

## Documentation

Project requirements, architecture, security controls, and implementation careers are maintained in the [docs directory](docs/README.md).

Start here:
- [Product specification](docs/PRODUCT_SPEC.md)
- [System architecture](docs/ARCHITECTURE.md)
- [Security model](docs/SECURITY_MODEL.md)
- [MCP and platform integrations](docs/MCP_AND_INTEGRATIONS.md)
- [Development roadmap and implementation careers](docs/DEVELOPMENT_ROADMAP.md)

## Engineering principles

- Security-first engineering.
- Performance and resource efficiency.
- Modular, maintainable architecture.
- Local-first execution and privacy by default.
- Reproducible analysis and evidence-based findings.
- Automated testing and independent security verification.
- Responsible, authorized, and non-destructive scanning.

## Project status

Initial development and architecture phase. Capabilities are not considered available until implemented, tested, and documented.

## License

To be determined before the first public release.
