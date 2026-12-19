# SAST Rules and Limitations

This document is the normative catalogue for the `sast` engine shipped in
`crates/rss-sast` (rule version `1.0.0`, rule set version `2026.12.1`, engine
name `sast`). The engine performs deterministic static application security
testing on Rust, JavaScript/TypeScript and Python source files from the
bounded in-memory repository snapshot produced by discovery. Every rule is a
compiled Rust `regex` pattern evaluated against language-aware masked source
lines. The engine never executes project code, build scripts, package managers
or external analyzers.

## Detection model

### Language-aware lexer

Before matching, every source line passes through `LineLexer::mask_line`
(`crates/rss-sast/src/lexer.rs`), a stateful, line-oriented lexer that classifies
each byte as code, string or comment:

- **Comments are replaced with ASCII spaces** (line comments `//` and `#`,
  block comments `/* */` with nesting tracked for Rust, `#` for Python).
  Patterns inside comments can never match.
- **String literals are marked as non-code but retained byte-for-byte**, so
  rules that inspect literal arguments (shell names, hash algorithm names)
  still see their input, while `is_code_at(match.start)` rejects matches that
  begin inside a literal. Covered syntax: quoted strings with escapes, Rust
  character literals (lifetimes such as `'a` are not treated as literals), Rust
  raw strings `r#"…"#`, JavaScript template literals (state carries across
  lines), and Python triple-quoted strings/docstrings (state carries across
  lines).
- **Masking preserves byte lengths and offsets**, so line and column numbers
  always refer to the original source line.

State for block comments, normal/raw strings, template literals and
triple-quoted strings carries across line boundaries. JavaScript/TypeScript and
Rust share `//`-comment handling; Python uses `#` only.

A regex match produces a finding candidate only when:

1. the rule supports the file's language;
2. the match is non-empty;
3. the match **starts in code** (`is_code_at`), not in a comment or string;
4. the rule's start guard passes (see below);
5. no rule-specific contextual suppression applies.

`StartGuard::NotMember` additionally rejects matches whose preceding byte is
alphanumeric, `_`, `$` or `.` (so `evaluate(` does not match `eval(` and
`sandbox.eval(` does not trigger). It is used by `RSS-SAST-005` and
`RSS-SAST-010`.

### Contextual suppressions

One documented suppression reduces false positives without weakening the
remaining coverage:

- `RSS-SAST-012` (Python unsafe deserialization): `yaml.load(` is suppressed
  only when a safe loader name (`SafeLoader`, `CSafeLoader`, `BaseLoader`)
  appears in code inside that call's balanced argument list. Multi-line
  safe-loader calls remain a documented limitation, and loader names inside
  string literals do not suppress detection.

### Candidate ordering and bounds

Per line, candidates are sorted by start offset, end offset and rule id, and
duplicate (rule, span) pairs are deduplicated. Report-level sorting then orders
findings by severity, category, rule id, location and id and deduplicates
finding ids.

| Bound | Value |
| --- | --- |
| Maximum findings per SAST run (`MAX_SAST_FINDINGS`) | 10,000 |
| Maximum snippet length (`MAX_SNIPPET_CHARS`) | 160 characters (trailing `...`) |

When the finding cap is reached, matching stops, the run is marked truncated
(`sast.findings_truncated=true`) and warning diagnostic `sast.findings_limit`
is emitted. Cooperative cancellation checkpoints run before analysis, per file
and per source line; cancellation yields `RssError::Cancelled` (exit `3`).

## Rule catalogue

Severity and confidence are separate dimensions: severity describes impact if
the flagged construct is exploitable; confidence describes how sure the matcher
is that the construct is the risky pattern without data-flow analysis.

| Rule | Title | Severity | Confidence | Languages | CWE | Detection |
| --- | --- | --- | --- | --- | --- | --- |
| `RSS-SAST-001` | OS shell process spawned from Rust code | Medium | High | Rust | CWE-78 | `Command::new("sh\|bash\|zsh\|dash\|ksh\|fish\|cmd[.exe]\|powershell[.exe]")` |
| `RSS-SAST-002` | TLS certificate verification disabled in Rust | High | High | Rust | CWE-295 | `danger_accept_invalid_certs(true)` / `danger_accept_invalid_hostnames(true)` |
| `RSS-SAST-003` | Weak hash algorithm (MD5 or SHA-1) used in Rust | Low | Medium | Rust | CWE-327 | `Md5/Sha1::new\|default\|digest\|from`, `md5/sha1::compute\|digest` |
| `RSS-SAST-004` | Unsafe Rust block or item requires memory-safety review | Medium | High | Rust | CWE-119 | `unsafe {`, `unsafe fn`, `unsafe impl`, `unsafe trait` |
| `RSS-SAST-005` | Dynamic code execution via eval or Function constructor | High | Medium | JS, TS | CWE-95 | `eval(`, `new Function(`, `Function(` (NotMember guard) |
| `RSS-SAST-006` | HTML sink assignment may enable DOM cross-site scripting | High | Medium | JS, TS | CWE-79 | `.innerHTML/.outerHTML =/+=`, `document.write(ln)`, `.insertAdjacentHTML(`, `dangerouslySetInnerHTML =` |
| `RSS-SAST-007` | TLS certificate validation disabled in Node.js | High | High | JS, TS | CWE-295 | `rejectUnauthorized: false`, `strictSSL: false`, `NODE_TLS_REJECT_UNAUTHORIZED = 0` |
| `RSS-SAST-008` | Weak hash algorithm (MD5 or SHA-1) used in JavaScript/TypeScript | Low | Medium | JS, TS | CWE-327 | `createHash/createHmac('md5'\|'sha1')` |
| `RSS-SAST-009` | OS shell command execution in Python | High | High | Python | CWE-78 | `os.system(`, `os.popen(`, `shell=True` |
| `RSS-SAST-010` | Dynamic code execution via eval or exec in Python | High | Medium | Python | CWE-95 | `eval(`, `exec(` (NotMember guard) |
| `RSS-SAST-011` | TLS certificate verification disabled in Python | High | Medium | Python | CWE-295 | `verify=False[,)]`, `ssl._create_unverified_context(` |
| `RSS-SAST-012` | Unsafe Python deserialization of untrusted data | High | Medium | Python | CWE-502 | `pickle/cPickle.load[s]/Unpickler(`, `yaml.load(` (safe-loader suppression) |

Rule details and remediation guidance follow.

### `RSS-SAST-001` — OS shell process spawned from Rust code

- **Severity/Confidence:** Medium / High. **Languages:** Rust. **CWE:** CWE-78
  (OS Command Injection).
- **Detection:** construction of `std::process::Command` with a supported shell
  binary (`sh`, `bash`, `zsh`, `dash`, `ksh`, `fish`, `cmd`, `cmd.exe`,
  `powershell`, `powershell.exe`, optionally with a leading path). Member names
  like `bashful` do not match.
- **Risk:** shell invocations are a command-injection risk when any argument or
  command string derives from untrusted input.
- **Remediation:** avoid spawning a shell; execute the intended program
  directly with `Command::new` and pass arguments separately. If a shell is
  unavoidable, pass only constant commands and validate or encode all dynamic
  values as data arguments rather than shell syntax.

### `RSS-SAST-002` — TLS certificate verification disabled in Rust

- **Severity/Confidence:** High / High. **Languages:** Rust. **CWE:** CWE-295
  (Improper Certificate Validation).
- **Detection:** `danger_accept_invalid_certs(true)` or
  `danger_accept_invalid_hostnames(true)`; the `false` variants do not match.
- **Risk:** disabling verification removes server authentication and enables
  man-in-the-middle attacks.
- **Remediation:** enable certificate and hostname verification. Configure a
  trusted CA bundle or pin certificates explicitly instead of disabling
  validation; never ship validation bypasses in production code.

### `RSS-SAST-003` — Weak hash algorithm (MD5 or SHA-1) used in Rust

- **Severity/Confidence:** Low / Medium. **Languages:** Rust. **CWE:** CWE-327
  (Use of a Broken or Risky Cryptographic Algorithm).
- **Detection:** direct construction or use of MD5/SHA-1 through common Rust
  crate APIs (`Md5::new/default/digest/from`, `Sha1::new/default/digest/from`,
  `md5::compute/digest`, `sha1::compute/digest`). `Sha256` does not match.
- **Risk:** MD5 and SHA-1 are unsuitable for collision-resistant integrity or
  password hashing but can be legitimate non-security checksums.
- **Remediation:** use SHA-256 or stronger for integrity and signatures, and a
  memory-hard password hash such as Argon2 for credentials. If MD5/SHA-1 is
  required for a non-security compatibility checksum, document the rationale
  and consider a path/rule suppression in policy.

### `RSS-SAST-004` — Unsafe Rust block or item requires memory-safety review

- **Severity/Confidence:** Medium / High. **Languages:** Rust. **CWE:** CWE-119
  (Improper Restriction of Operations within the Bounds of a Memory Buffer).
- **Detection:** `unsafe` blocks (`unsafe {`), functions (`unsafe fn`),
  implementations (`unsafe impl`) and traits (`unsafe trait`).
- **Risk:** unsafe code shifts memory-safety obligations to the developer and
  should be justified and reviewed. This is an audit aid, not a vulnerability
  claim.
- **Remediation:** review the unsafe region for violated aliasing, bounds,
  initialization and `Send`/`Sync` invariants. Prefer safe abstractions,
  minimize the unsafe surface, document required safety invariants and add
  targeted tests or Miri checks where practical.

### `RSS-SAST-005` — Dynamic code execution via eval or Function constructor

- **Severity/Confidence:** High / Medium. **Languages:** JavaScript,
  TypeScript. **CWE:** CWE-95 (Improper Neutralization of Directives in
  Dynamically Evaluated Code, 'Eval Injection').
- **Detection:** `eval(`, `new Function(` and `Function(` calls, with the
  NotMember guard (so `evaluate(` and `sandbox.eval(` do not match; `function`
  declarations do not match).
- **Risk:** dynamic code execution is dangerous when any portion of the string
  is attacker-influenced and can enable code injection.
- **Remediation:** remove `eval` and string-based `Function` construction. Use
  `JSON.parse` for data, explicit parsing or dispatch tables for behavior, and
  keep code execution paths free of untrusted strings.

### `RSS-SAST-006` — HTML sink assignment may enable DOM cross-site scripting

- **Severity/Confidence:** High / Medium. **Languages:** JavaScript,
  TypeScript. **CWE:** CWE-79 (Improper Neutralization of Input During Web
  Page Generation, Cross-site Scripting).
- **Detection:** assignments to `.innerHTML`/`.outerHTML` (`=` or `+=`, not
  comparisons), `document.write`/`document.writeln(`, `.insertAdjacentHTML(`
  and `dangerouslySetInnerHTML =` usage. Reads (`element.innerHTML ===
  expected`) and type declarations (`dangerouslySetInnerHTML?: string`) do not
  match.
- **Risk:** assigning untrusted data to these sinks enables DOM-based
  cross-site scripting.
- **Remediation:** use `textContent` or safe DOM construction for untrusted
  values. If HTML rendering is required, sanitize with a maintained allowlist
  sanitizer and enforce Trusted Types or framework escaping; avoid
  `document.write` and `dangerouslySetInnerHTML` with user-controlled data.

### `RSS-SAST-007` — TLS certificate validation disabled in Node.js

- **Severity/Confidence:** High / High. **Languages:** JavaScript,
  TypeScript. **CWE:** CWE-295.
- **Detection:** `rejectUnauthorized: false`, `strictSSL: false` and the
  process-wide `NODE_TLS_REJECT_UNAUTHORIZED = 0` (or `'0'`) override. `true`
  and `'1'` values do not match.
- **Risk:** disabling validation removes TLS server authentication.
- **Remediation:** remove certificate validation overrides and configure the
  trusted CA bundle or client certificates correctly. Never disable TLS
  verification in production; use a local test CA for development endpoints.

### `RSS-SAST-008` — Weak hash algorithm (MD5 or SHA-1) used in JavaScript/TypeScript

- **Severity/Confidence:** Low / Medium. **Languages:** JavaScript,
  TypeScript. **CWE:** CWE-327.
- **Detection:** Node.js `createHash('md5'|'sha1')` and
  `createHmac('md5'|'sha1')`. `sha256` and other algorithms do not match.
- **Risk:** these algorithms are unsuitable for collision-resistant integrity,
  signatures or password hashing but can be intentional non-security checksums.
- **Remediation:** use `sha256` or a stronger digest for integrity and
  signatures, and Argon2/scrypt/bcrypt for passwords. Document any
  compatibility-only legacy use and suppress it through policy where
  appropriate.

### `RSS-SAST-009` — OS shell command execution in Python

- **Severity/Confidence:** High / High. **Languages:** Python. **CWE:** CWE-78.
- **Detection:** `os.system(`, `os.popen(` and `shell=True` keyword arguments
  in executable code (including aliased imports and multi-line calls where the
  keyword is on the scanned line). `shell=False`, list-argument calls without
  `shell=True` and literal text `"shell=True"` do not match.
- **Risk:** shell interpretation turns untrusted commands or arguments into
  command-injection vulnerabilities.
- **Remediation:** prefer `subprocess` with `shell=False` and an explicit
  argument list. If shell syntax is required, pass only constant command
  templates and validate or quote all dynamic values; avoid `os.system` and
  `os.popen`.

### `RSS-SAST-010` — Dynamic code execution via eval or exec in Python

- **Severity/Confidence:** High / Medium. **Languages:** Python. **CWE:**
  CWE-95.
- **Detection:** `eval(` and `exec(` calls with the NotMember guard (so
  `evaluate(`, `executor.` and `obj.eval(` do not match). Matches inside
  triple-quoted docstrings are masked.
- **Risk:** dynamic execution of attacker-influenced data enables arbitrary
  code execution.
- **Remediation:** remove `eval` and `exec` where possible. Use
  `ast.literal_eval` for simple literals, explicit parsing or dispatch mappings
  for behavior, and ensure no untrusted input reaches code-execution builtins.

### `RSS-SAST-011` — TLS certificate verification disabled in Python

- **Severity/Confidence:** High / Medium. **Languages:** Python. **CWE:**
  CWE-295.
- **Detection:** `verify=False` keyword arguments followed by an argument
  separator or closing parenthesis, and `ssl._create_unverified_context(`.
  Stand-alone boolean assignments such as `verify = False`, `verify=True` and
  `ssl.create_default_context()` do not match.
- **Risk:** both disable TLS certificate validation and permit
  man-in-the-middle attacks.
- **Remediation:** keep certificate verification enabled and configure a
  trusted CA bundle or client certificate for private services. Never disable
  verification in production endpoints.

### `RSS-SAST-012` — Unsafe Python deserialization of untrusted data

- **Severity/Confidence:** High / Medium. **Languages:** Python. **CWE:**
  CWE-502 (Deserialization of Untrusted Data).
- **Detection:** `pickle.loads`/`pickle.load`/`pickle.Unpickler(`,
  `cPickle.*` equivalents and `yaml.load(`; the safe-loader suppression above
  excludes `yaml.load(..., Loader=yaml.SafeLoader/CSafeLoader/BaseLoader)`
  within the same balanced call. `pickle.dumps`, `json.loads` and
  `yaml.safe_load` do not match.
- **Risk:** pickle data can execute arbitrary code during deserialization, and
  `yaml.load` is unsafe unless a safe loader is explicitly selected.
- **Remediation:** use JSON or another data-only format for untrusted input.
  For configuration YAML, use `yaml.safe_load` or an explicit `SafeLoader`;
  never unpickle data from untrusted or unauthenticated sources.

## Findings and evidence

Every SAST finding contains:

- stable rule metadata (id `RSS-SAST-0NN`, title, category `sast`, severity,
  confidence, description, remediation, tags, engine `sast`, rule version
  `1.0.0`) plus a CWE reference
  `https://cwe.mitre.org/data/definitions/<number>.html`;
- a file location (`path`, 1-based `start_line`/`end_line` on the same line,
  1-based character `column` computed against the raw line);
- evidence with a fixed summary instructing manual review, one redacted
  snippet (control characters replaced by spaces, secret values masked by the
  central `Redactor`, truncated at 160 characters) and attributes:

| Evidence attribute | Meaning |
| --- | --- |
| `language` | `rust`, `javascript`, `typescript` or `python` |
| `cwe` | `CWE-<number>` of the rule |
| `detection` | always `language_aware_regex` |
| `rule_version` | `1.0.0` for every shipped rule |

Finding ids derive deterministically from rule, location and fingerprint; the
finding location uses the raw relative path and the whole report passes through
centralized redaction before output.

## Engine metadata, diagnostics and limitations

`rss scan` wires `SastEngine` after `secrets` and `sca` (subject to
`scan.disabled_engines`). The engine applies to repository targets only and
contributes the following scan-report metadata keys:

| Metadata key | Meaning |
| --- | --- |
| `sast.rules_evaluated` | Number of shipped rules (12). |
| `sast.files_scanned` | Snapshot source files in a supported SAST language. |
| `sast.files_rust` / `sast.files_javascript` / `sast.files_typescript` / `sast.files_python` | Files scanned per language. |
| `sast.unsupported_source_files_skipped` | Recognized source files in languages without implemented SAST rules; not analyzed. |
| `sast.findings` | Findings emitted by this engine. |
| `sast.findings_truncated` | `true` when the 10,000-finding cap suppressed further matches. |
| `sast.rule_set_version` | `2026.12.1`. |
| `limitations` | SAST limitation statement, also copied into `report.limitations`. |

Diagnostic codes (both warning level, engine `sast`):

- `sast.unsupported_source_files` — recognized source files use languages
  without implemented SAST rules and were not analyzed.
- `sast.findings_limit` — findings were capped at `MAX_SAST_FINDINGS`;
  additional matches were not reported.

## Evaluation measurement (synthetic fixtures)

Fixtures live under `crates/rss-sast/tests/fixtures/{positive,negative}`. The
positive corpus has one file per rule (12 files) with known-lookalike decoys;
the negative corpus has 5 admitted files (benign Rust, JavaScript, TypeScript
and Python source plus `main.go` as an unsupported-language file). The
end-to-end test `crates/rss-sast/tests/fixtures_eval.rs` runs both corpora
through repository discovery and the orchestrator with `SastEngine` only and
asserts exact (file, line, rule) tuples, metadata, diagnostics and
limitations.

Executed command (2026-12-19):

```bash
cargo test -p rss-sast --test fixtures_eval -- --nocapture
```

Observed result: 3 tests passed. Observed evaluation lines:

```text
sast-eval positive: expected=12 detected=12 true_positives=12 false_positives=0 false_negatives=0 precision=1.000 recall=1.000
sast-eval negative: files_scanned=5 findings=0 false_positives=0 false_positive_rate=0.000 unsupported_skipped=1
```

The positive corpus reaches **12/12 rule coverage (recall 1.000) with 0 false
positives**; severity summary asserted by the test is 8 high, 2 medium, 2 low.
In the negative corpus the engine scanned 4 supported-language files
(`sast.files_scanned=4`), skipped 1 unsupported Go file
(`sast.unsupported_source_files_skipped=1`, warning diagnostic
`sast.unsupported_source_files`) and produced **0 findings (0 false
positives)**. These are small synthetic corpora, not a statistically
representative real-world benchmark; they demonstrate rule behavior and
precision on known lookalikes only.

## Known false-positive and false-negative limitations

- Rules are deterministic, line-oriented regular-expression checks with
  lightweight comment/string masking; a clean scan **cannot prove an
  application is free of vulnerabilities**.
- Rules do not perform full parsing, AST analysis, type inference,
  interprocedural or multi-line data-flow/taint tracking, so obfuscated, split,
  aliased or multi-line constructs can be missed and benign use of flagged APIs
  can produce false positives.
- JavaScript regular-expression literals, template interpolation, JSX
  expressions, Python f-string expressions and complex nested string/comment
  syntax are not fully parsed.
- Cross-line constructs whose signature spans multiple lines are only matched
  when the relevant tokens share one line (the safe-loader suppression and the
  `shell=True` argument check are same-line analyses).
- `RSS-SAST-004` flags every unsafe region as a review requirement, not a
  vulnerability; widespread idiomatic unsafe use produces volume that must be
  triaged or suppressed by policy.
- Findings require manual triage and data-flow confirmation; the engine never
  executes project code, build scripts, package managers or external analyzers.
- Only source files admitted by bounded discovery and classified as
  `rust`/`javascript`/`typescript`/`python` are analyzed; unsupported source
  files are counted and reported, never silently treated as clean.
