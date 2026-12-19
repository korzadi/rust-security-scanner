# Contributing to Rust Security Scanner

Rust Security Scanner (RSS) is a security-sensitive Rust workspace. Contributions
must preserve the security model in `docs/SECURITY_MODEL.md` and the career
acceptance gates in `docs/DEVELOPMENT_ROADMAP.md`.

## Local development

Requirements:

- Rust stable toolchain with `rustfmt` and `clippy` (`rust-toolchain.toml` tracks stable).
- Linux (primary supported platform).
- Optional: PostgreSQL 14+ for cloud persistence tests (`RSS_TEST_DATABASE_URL`).

Commands:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets
cargo build --workspace --release
```

On memory-constrained machines set `CARGO_BUILD_JOBS=2`.

Development install of the CLI:

```bash
CARGO_BUILD_JOBS=2 cargo install --path crates/rss-cli --locked
rss discover . --format json
rss scan . --format json
```

See `docs/CLI_CONTRACT.md` for the command, output-schema, discovery-safety and
exit-code contract, `docs/SECRET_RULES.md` for the secret detection rules and
limitations, `docs/SCA_ENGINE.md` for dependency analysis, OSV/cache behavior
and data-source licensing, `docs/SAST_RULES.md` for the SAST rule catalogue,
lexer behavior, diagnostics and limitations, and `docs/adr/` for architecture
decisions.

## Workspace rules

- Crates are added only when their career begins; no empty placeholder crates.
- Shared contracts live in `rss-core`; scanners normalize findings to that model.
- Secrets and credentials must never be printed, logged, persisted in plaintext,
  returned through MCP/API, or committed. Use `rss_core::redact` for output paths.
- New detection rules require positive and negative tests and documented limits.
  This applies to SAST rules in particular: every new `rss-sast` rule needs a
  positive fixture that triggers it and negative lookalike fixtures that do not
  (see `crates/rss-sast/src/rules.rs` and `docs/SAST_RULES.md`), plus updates to
  the `docs/SAST_RULES.md` catalogue and fixture evaluation.
- New dependencies require review of maintenance, license and security posture;
  pin them through `Cargo.lock`.
- Tests must contain real assertions. Do not weaken or ignore failing tests to
  obtain a green build.
- Web/API scanning features must remain passive, bounded and authorized-only.
- Work happens on `main`; commits are descriptive and career-scoped.

## Adding a configuration field

1. Add the field with a safe default in `rss-core/src/config.rs`.
2. Validate it in `Config::validate` and test rejection of invalid values.
3. Document the field in configuration documentation.
4. Never store credentials in configuration; reference environment variables or
   OS-protected credential storage instead.

## Reporting vulnerabilities

Do not open a public issue containing exploit details. Use the private channel
documented in `SECURITY.md` once the repository publishes it (Career 10). Until
then, contact the repository owner privately through GitHub.
