# Secret Detection Rules and Limitations

This document is the normative catalogue for the `secrets` engine shipped in
`crates/rss-secrets` (rule set version `1.0.0`). Rules are deterministic
line-oriented regular expressions evaluated against every admitted repository
text file. The optional entropy heuristic is one additional rule
(`RSS-SECRET-012`) and can be disabled independently.

Raw secret values are never written into findings, diagnostics, metadata,
reports, terminal output or logs. Each finding contains only:

- stable rule metadata (id, title, category, severity, confidence, description,
  remediation, tags, engine `secrets`, rule version `1.0.0`);
- a file location (`path`, 1-based line, 1-based character column);
- redacted evidence with a fixed summary and attributes `fingerprint`
  (`sha256:<16 lowercase hex>` truncated SHA-256), `detection`
  (`pattern`, `assignment_pattern` or `entropy_heuristic`) and `rule_version`.

The finding location uses the raw relative path; serialization and CLI output
pass the report through the centralized `rss_core::redact::Redactor`, so any
credential-like substring in a path is masked as well.

## Rule catalogue

Severity and confidence are separate dimensions. Severity describes impact if
the value is a live credential; confidence describes how sure the matcher is
that the value is a credential without contacting the provider.

| Rule | Title | Severity | Confidence | Detection |
| --- | --- | --- | --- | --- |
| `RSS-SECRET-001` | AWS access key identifier exposed | Critical | High | `AKIA`/`ASIA` + 16 uppercase alphanumerics |
| `RSS-SECRET-002` | GitHub token exposed | Critical | High | `ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_` + 36+ alphanumerics |
| `RSS-SECRET-003` | GitHub fine-grained personal access token exposed | Critical | High | `github_pat_` + 20+ token characters |
| `RSS-SECRET-004` | GitLab token exposed | Critical | High | `glpat-` + 20+ token characters |
| `RSS-SECRET-005` | Slack token exposed | High | High | `xox[baprs]-` + 10+ token/hyphen characters |
| `RSS-SECRET-006` | Stripe live secret key exposed | Critical | High | `sk_live_` or `rk_live_` + 16+ alphanumerics |
| `RSS-SECRET-007` | Google API key exposed | High | High | `AIza` + 35 alphanumerics/`_`/`-` |
| `RSS-SECRET-008` | JSON Web Token exposed | Medium | Medium | three dot-separated base64url-like segments; header starts `eyJ` |
| `RSS-SECRET-009` | Private key material exposed | Critical | High | `-----BEGIN ... PRIVATE KEY-----` header |
| `RSS-SECRET-010` | Bearer authorization token exposed | Medium | Medium | `Bearer` + 16+ token characters |
| `RSS-SECRET-011` | Generic secret assigned in source or configuration | Medium | Medium | secret-like key assigned an 8+ character literal |
| `RSS-SECRET-012` | High-entropy secret-like string exposed | Medium | Medium | quoted high-entropy token-like literal (heuristic) |

Every shipped rule has a positive fixture and multiple negative lookalike
fixtures in `crates/rss-secrets/src/rules.rs`. A unit test isolates each rule
and asserts its positive fixture triggers only that rule and every negative
fixture triggers nothing.

### `RSS-SECRET-011` generic assignment details

Key names are matched case-insensitively when they end in or contain one of:
`password`, `passwd`, `pwd`, `secret`, `api_key`/`api-key`, `access_key`/
`access-key`, `access_token`/`access-token`, `auth_token`/`auth-token`,
`refresh_token`/`refresh-token`, `private_key`/`private-key`.

The assigned value must be 8 or more characters and either quoted with `"`/`'`
or an unquoted token (`A-Za-z0-9_+/=-`). The matcher skips values that:

- contain whitespace (except within quotes; quotes containing spaces are still
  skipped because natural-language sentences are not treated as secrets);
- contain placeholder indicators such as `[redacted`, `${`, `{{`, `<`, `$`,
  `%`, `changeme`, `placeholder`, `replace_me`, `replace-me`, `replaceme`,
  `your_`, `your-`, `dummy`, `example`, `sample`, `not_a_secret`,
  `not-a-secret`, `process.env`, `os.environ`, `std::env`, `system.getenv` or
  `getenv`;
- are made of at most two distinct characters;
- are unquoted and all uppercase/digits/underscore (environment references such
  as `ALL_UPPERCASE_REFERENCE`);
- are unquoted and immediately followed by expression/chaining syntax
  (alphanumeric, `_`, `+`, `/`, `=`, `.`, `,`, `;`, `:`, `(`, `[`, `-`), which
  rejects member access (`config.secret`) and calls (`get_secret()`).

The key prefix is intentionally broad to reduce false negatives; this rule is
expected to need path/rule exclusions on projects with literal test fixtures.

### `RSS-SECRET-012` entropy heuristic

Controlled by `[secrets]` configuration:

| Field | Default | Validation | Effect |
| --- | --- | --- | --- |
| `entropy_enabled` | `true` | boolean | Disables rule 012 and emits info diagnostic `secrets.entropy_disabled` |
| `entropy_threshold` | `4.5` | `3.0..=8.0` | Minimum Shannon entropy in bits per character |
| `entropy_min_length` | `20` | `8..=1024` | Minimum literal length in characters |

Additional bounds: maximum candidate length 4096 characters, ASCII only,
characters limited to `A-Za-z0-9+/=_-`, must contain at least one lowercase
letter, one uppercase letter and one digit, at least 10 distinct characters,
and must not match the placeholder filters above. Manifests and lockfiles
(`manifest`, `lockfile`, `unsupported_manifest`, `unsupported_lockfile`) are
never evaluated by rule 012 to avoid package integrity hashes and dependency
metadata; source, other text and unsupported source files are eligible.

Quoted string delimiters `"`, `'` and backticks are matched, with no escaping
support inside the literal. Lowercase-only hex digests, long repeated strings,
URLs (which contain punctuation outside the allowed set and are generally not
mixed-class token-like), human text, and short values are rejected.

## Overlap resolution

Candidates on the same line are sorted by matcher priority (pattern rules 100,
generic assignment 50, entropy 20), then by start, end and rule id. Overlapping
candidates are discarded in favor of the earlier selected candidate, so a
provider-specific pattern wins over a generic assignment over the same span.
Selected candidates are sorted by start, end and rule id. Report-level sorting
then orders findings by severity, category, rule id, location and id, and
deduplicates finding ids.

## Exclusions and diagnostics

Configuration:

```toml
[secrets]
entropy_enabled = true
entropy_threshold = 4.5
entropy_min_length = 20
exclusions = ["RSS-SECRET-012"]
exclude_paths = ["tests/fixtures/**", "*.lock"]
```

- `exclusions` contains rule ids. Unknown ids are ignored and produce a
  `secrets.unknown_exclusion` warning whose message is redacted (so an
  accidentally pasted secret in the exclusion list is not echoed raw). Active
  exclusions produce `secrets.exclusions_configured` warning listing rule ids.
- `exclude_paths` contains relative-path globs using the discovery glob
  semantics (`*`/`?` do not cross `/`, `**` crosses directories). Invalid
  patterns fail configuration validation. Excluded files produce a
  `secrets.paths_excluded` warning with the count; files are not analyzed.
- Rule 012 skipped due to configuration produces `secrets.entropy_disabled`
  info diagnostic.

Exclusions reduce coverage and are reported, never hidden. Excluded files are
not listed individually (only counted); discovery's own exclusion report still
applies to `scan.exclude_*` settings.

## Evaluation measurement (synthetic fixtures)

Fixtures live under `crates/rss-secrets/tests/fixtures/{positive,negative}`.
Positive fixtures cover each of the 12 rules; negative fixtures contain benign
Rust/TypeScript/Python, Markdown, `.env.example`, `Cargo.toml`, `Cargo.lock`,
`package.json` and `package-lock.json` content with placeholders, environment
references, URLs, lowercase hex hashes, repeated strings and short tokens.

Executed command (2026-12-18):

```bash
CARGO_BUILD_JOBS=2 cargo test -p rss-secrets --all-targets -- --nocapture
```

Observed evaluation lines:

```text
secret-eval positive: expected=12 detected=12 true_positives=12 false_positives=0 false_negatives=0 precision=1.000 recall=1.000
secret-eval negative: files_scanned=8 findings=0 false_positives=0 false_positive_rate=0.000
```

The end-to-end fixture tests also run through repository discovery and the
orchestrator and assert that serialized reports contain none of the synthetic
raw secret strings. The negative corpus includes 8 admitted files (one
unsupported `.py` source implementation is counted in `files_scanned` by the
test through the snapshot, not all files are token-bearing; see fixture
contents).

These are small synthetic corpora, not a statistically representative
real-world benchmark. They demonstrate rule behavior and precision on known
lookalikes only. The negative corpus has 8 admitted files (Rust, TypeScript and
Python source, Markdown, `.env.example`, Cargo manifest/lockfile and npm
manifest/lockfile), and the positive corpus has one file per rule (12 files).

## Known false-positive and false-negative limitations

- Pattern rules match shapes and do not validate credentials with providers.
  Test fixtures, documentation examples, dumps, templates and revoked values
  can match. Confirm liveness/impact before rotation.
- `RSS-SECRET-009` detects PEM private key header lines only, not key validity;
  documentation showing a header in prose can match. Public keys and
  certificates are excluded.
- `RSS-SECRET-008` (JWT) and `RSS-SECRET-010` (Bearer) are medium confidence:
  test tokens and sample JWTs can match.
- `RSS-SECRET-011` uses a broad key-name filter and simple placeholder heuristics
  that can miss unusual key names or flag literal non-secrets in configs/tests.
- `RSS-SECRET-012` is a heuristic. It cannot distinguish opaque credentials from
  IDs or hashes with mixed case and digits; it skips manifests/lockfiles but can
  still flag large test identifiers or data. Threshold/min-length changes can
  shift recall/precision; tune in configuration and keep fixtures updated.
- Detection is line-oriented: multi-line secrets other than the PEM header,
  split/concatenated literals, encoded/encrypted/obfuscated credentials,
  non-UTF-8 or binary payloads, and values in skipped/oversized/excluded files
  are not detected.
- Minified files and huge single lines are bounded only by discovery file size
  limits; regex evaluation is line-local and linear-time (Rust `regex` crate),
  with cooperative checkpoints between lines.
- The engine does not inspect git history, container images, archives or
  external secret stores.
