//! SAST rule metadata, patterns and documented weakness mappings.
//!
//! Every released rule has stable metadata, explicit supported languages,
//! CWE traceability and synthetic positive/negative samples. Patterns are
//! evaluated against language-aware masked source lines (see `lexer`).

use std::sync::OnceLock;

use regex::Regex;
use rss_core::model::{Confidence, FindingCategory, RuleCatalog, RuleMetadata, Severity};

use crate::lexer::Language;

/// Stable engine name used in findings, diagnostics and rule metadata.
pub const ENGINE_NAME: &str = "sast";

/// Rule version assigned to every rule in this release.
pub const RULE_VERSION: &str = "1.0.0";

/// Stable rule identifier constants.
pub mod ids {
    pub const RUST_SHELL_COMMAND: &str = "RSS-SAST-001";
    pub const RUST_TLS_DISABLED: &str = "RSS-SAST-002";
    pub const RUST_WEAK_HASH: &str = "RSS-SAST-003";
    pub const RUST_UNSAFE_CODE: &str = "RSS-SAST-004";
    pub const JS_DYNAMIC_CODE: &str = "RSS-SAST-005";
    pub const JS_HTML_SINK: &str = "RSS-SAST-006";
    pub const JS_TLS_DISABLED: &str = "RSS-SAST-007";
    pub const JS_WEAK_HASH: &str = "RSS-SAST-008";
    pub const PYTHON_SHELL_COMMAND: &str = "RSS-SAST-009";
    pub const PYTHON_DYNAMIC_CODE: &str = "RSS-SAST-010";
    pub const PYTHON_TLS_DISABLED: &str = "RSS-SAST-011";
    pub const PYTHON_UNSAFE_DESERIALIZATION: &str = "RSS-SAST-012";
}

/// Match-start filtering to avoid treating member/method names as builtins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartGuard {
    /// Accept any match starting in code.
    None,
    /// Reject matches immediately preceded by a member/identifier character.
    NotMember,
}

/// Definition of one shipped SAST rule including validation samples.
#[derive(Debug, Clone)]
pub struct RuleDefinition {
    pub metadata: RuleMetadata,
    pub languages: &'static [Language],
    pub pattern: &'static str,
    pub start_guard: StartGuard,
    pub cwe: &'static str,
    /// Synthetic positive snippet that must trigger this rule.
    pub positive_fixture: &'static str,
    /// Synthetic negative lookalikes that must not trigger this rule.
    pub negative_fixtures: &'static [&'static str],
}

impl RuleDefinition {
    pub fn id(&self) -> &str {
        &self.metadata.id
    }
}

#[allow(clippy::too_many_arguments)]
fn base_rule(
    id: &str,
    title: &str,
    severity: Severity,
    confidence: Confidence,
    description: &str,
    remediation: &str,
    cwe: &str,
    tags: &[&str],
) -> RuleMetadata {
    let number = cwe.strip_prefix("CWE-").unwrap_or(cwe);
    let mut metadata = RuleMetadata::new(
        id,
        title,
        FindingCategory::Sast,
        severity,
        confidence,
        description,
        remediation,
    )
    .with_engine(ENGINE_NAME)
    .with_rule_version(RULE_VERSION)
    .with_reference(format!(
        "https://cwe.mitre.org/data/definitions/{number}.html"
    ))
    .with_tag(cwe.to_ascii_lowercase());
    for tag in tags {
        metadata = metadata.with_tag(*tag);
    }
    metadata
}

/// Build the documented rule definitions in stable identifier order.
pub fn rule_definitions() -> Vec<RuleDefinition> {
    vec![
        RuleDefinition {
            metadata: base_rule(
                ids::RUST_SHELL_COMMAND,
                "OS shell process spawned from Rust code",
                Severity::Medium,
                Confidence::High,
                "Detects std::process::Command construction that spawns a supported OS shell binary (sh, bash, zsh, dash, ksh, fish, cmd, cmd.exe, powershell or powershell.exe). Shell invocations are a command-injection risk when any argument or command string derives from untrusted input.",
                "Avoid spawning a shell; execute the intended program directly with Command::new and pass arguments separately. If a shell is unavoidable, pass only constant commands and validate or encode all dynamic values as data arguments rather than shell syntax.",
                "CWE-78",
                &["rust", "command-injection"],
            ),
            languages: &[Language::Rust],
            pattern: r#"\bCommand\s*::\s*new\s*\(\s*"(?:[^"]*/)?(?:sh|bash|zsh|dash|ksh|fish|cmd(?:\.exe)?|powershell(?:\.exe)?)"\s*\)"#,
            start_guard: StartGuard::None,
            cwe: "CWE-78",
            positive_fixture: "let _ = std::process::Command::new(\"sh\").arg(\"-c\").arg(cmd);",
            negative_fixtures: &[
                "let _ = std::process::Command::new(\"git\").arg(\"status\");",
                "// Command::new(\"sh\")",
                "let text = \"Command::new(\\\"sh\\\")\";",
                "let _ = Command::new(\"bashful\");",
            ],
        },
        RuleDefinition {
            metadata: base_rule(
                ids::RUST_TLS_DISABLED,
                "TLS certificate verification disabled in Rust",
                Severity::High,
                Confidence::High,
                "Detects TLS client configuration that accepts invalid certificates or hostnames via danger_accept_invalid_certs or danger_accept_invalid_hostnames set to true. Disabling verification removes server authentication and enables man-in-the-middle attacks.",
                "Enable certificate and hostname verification. Configure a trusted CA bundle or pin certificates explicitly instead of disabling validation; never ship validation bypasses in production code.",
                "CWE-295",
                &["rust", "tls"],
            ),
            languages: &[Language::Rust],
            pattern: r#"\bdanger_accept_invalid_(?:certs|hostnames)\s*\(\s*true\s*\)"#,
            start_guard: StartGuard::None,
            cwe: "CWE-295",
            positive_fixture: "let client = builder.danger_accept_invalid_certs(true);",
            negative_fixtures: &[
                "let client = builder.danger_accept_invalid_certs(false);",
                "// builder.danger_accept_invalid_hostnames(true)",
                "let note = \"danger_accept_invalid_certs(true)\";",
            ],
        },
        RuleDefinition {
            metadata: base_rule(
                ids::RUST_WEAK_HASH,
                "Weak hash algorithm (MD5 or SHA-1) used in Rust",
                Severity::Low,
                Confidence::Medium,
                "Detects direct construction or use of MD5 or SHA-1 hash functions through common Rust crate APIs. MD5 and SHA-1 are unsuitable for collision-resistant integrity or password hashing but can be legitimate non-security checksums.",
                "Use SHA-256 or stronger for integrity and signatures, and a memory-hard password hash such as Argon2 for credentials. If MD5/SHA-1 is required for a non-security compatibility checksum, document the rationale and consider a path/rule suppression in policy.",
                "CWE-327",
                &["rust", "cryptography"],
            ),
            languages: &[Language::Rust],
            pattern: r#"\b(?:Md5|Sha1)\s*::\s*(?:new|default|digest|from)\s*\(|\b(?:md5|sha1)\s*::\s*(?:compute|digest)\s*\("#,
            start_guard: StartGuard::None,
            cwe: "CWE-327",
            positive_fixture: "let mut hasher = Sha1::new();",
            negative_fixtures: &[
                "let mut hasher = Sha256::new();",
                "// let digest = md5::compute(data);",
                "let name = \"Sha1::new()\";",
            ],
        },
        RuleDefinition {
            metadata: base_rule(
                ids::RUST_UNSAFE_CODE,
                "Unsafe Rust block or item requires memory-safety review",
                Severity::Medium,
                Confidence::High,
                "Detects unsafe blocks, functions, traits and implementations in Rust source. Unsafe code is sometimes necessary, but it shifts memory-safety obligations to the developer and should be justified and reviewed.",
                "Review the unsafe region for violated aliasing, bounds, initialization and Send/Sync invariants. Prefer safe abstractions, minimize the unsafe surface, document required safety invariants and add targeted tests or Miri checks where practical.",
                "CWE-119",
                &["rust", "memory-safety"],
            ),
            languages: &[Language::Rust],
            pattern: r#"\bunsafe\s*(?:\{|fn\b|impl\b|trait\b)"#,
            start_guard: StartGuard::None,
            cwe: "CWE-119",
            positive_fixture: "unsafe { *ptr = 42; }",
            negative_fixtures: &[
                "fn safe() -> i32 { 42 }",
                "// unsafe { *ptr = 0; }",
                "let docs = \"unsafe { }\";",
                "pub const UNSAFE_CODE_FLAG: bool = false;",
            ],
        },
        RuleDefinition {
            metadata: base_rule(
                ids::JS_DYNAMIC_CODE,
                "Dynamic code execution via eval or Function constructor",
                Severity::High,
                Confidence::Medium,
                "Detects JavaScript/TypeScript eval calls and Function constructor calls that execute strings as code. Dynamic code execution is dangerous when any portion of the string is attacker-influenced and can enable code injection.",
                "Remove eval and string-based Function construction. Use JSON.parse for data, explicit parsing or dispatch tables for behavior, and keep code execution paths free of untrusted strings.",
                "CWE-95",
                &["javascript", "typescript", "code-injection"],
            ),
            languages: &[Language::JavaScript, Language::TypeScript],
            pattern: r#"\beval\s*\(|\bnew\s+Function\s*\(|\bFunction\s*\("#,
            start_guard: StartGuard::NotMember,
            cwe: "CWE-95",
            positive_fixture: "eval(userInput);",
            negative_fixtures: &[
                "evaluate(expression);",
                "const f = function () { return 1; };",
                "// eval(userInput);",
                "const text = \"eval(userInput)\";",
                "sandbox.eval(userInput);",
            ],
        },
        RuleDefinition {
            metadata: base_rule(
                ids::JS_HTML_SINK,
                "HTML sink assignment may enable DOM cross-site scripting",
                Severity::High,
                Confidence::Medium,
                "Detects assignments to innerHTML or outerHTML, document.write/document.writeln calls, insertAdjacentHTML calls and dangerouslySetInnerHTML usage. Assigning untrusted data to these sinks enables DOM-based cross-site scripting.",
                "Use textContent or safe DOM construction for untrusted values. If HTML rendering is required, sanitize with a maintained allowlist sanitizer and enforce Trusted Types or framework escaping; avoid document.write and dangerouslySetInnerHTML with user-controlled data.",
                "CWE-79",
                &["javascript", "typescript", "xss"],
            ),
            languages: &[Language::JavaScript, Language::TypeScript],
            pattern: r#"\.(?:innerHTML|outerHTML)\s*\+?=(?:[^=]|$)|\bdocument\.write(?:ln)?\s*\(|\.insertAdjacentHTML\s*\(|\bdangerouslySetInnerHTML\s*="#,
            start_guard: StartGuard::None,
            cwe: "CWE-79",
            positive_fixture: "element.innerHTML = userInput;",
            negative_fixtures: &[
                "element.textContent = userInput;",
                "if (element.innerHTML === expected) {}",
                "// element.innerHTML = userInput;",
                "const text = \"element.innerHTML = userInput\";",
                "element.innerHTML == expected;",
                "dangerouslySetInnerHTML?: string;",
            ],
        },
        RuleDefinition {
            metadata: base_rule(
                ids::JS_TLS_DISABLED,
                "TLS certificate validation disabled in Node.js",
                Severity::High,
                Confidence::High,
                "Detects Node.js TLS/HTTP client options rejectUnauthorized: false, strictSSL: false and the process-wide NODE_TLS_REJECT_UNAUTHORIZED=0 override. Disabling validation removes TLS server authentication.",
                "Remove certificate validation overrides and configure the trusted CA bundle or client certificates correctly. Never disable TLS verification in production; use a local test CA for development endpoints.",
                "CWE-295",
                &["javascript", "typescript", "tls"],
            ),
            languages: &[Language::JavaScript, Language::TypeScript],
            pattern: r#"\brejectUnauthorized\s*:\s*false\b|\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*(?:0|['"]0['"])|\bstrictSSL\s*:\s*false\b"#,
            start_guard: StartGuard::None,
            cwe: "CWE-295",
            positive_fixture: "const agent = new https.Agent({ rejectUnauthorized: false });",
            negative_fixtures: &[
                "const agent = new https.Agent({ rejectUnauthorized: true });",
                "const note = \"rejectUnauthorized: false\";",
                "// process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';",
                "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '1';",
            ],
        },
        RuleDefinition {
            metadata: base_rule(
                ids::JS_WEAK_HASH,
                "Weak hash algorithm (MD5 or SHA-1) used in JavaScript/TypeScript",
                Severity::Low,
                Confidence::Medium,
                "Detects Node.js createHash or createHmac calls using md5 or sha1. These algorithms are unsuitable for collision-resistant integrity, signatures or password hashing but can be intentional non-security checksums.",
                "Use sha256 or a stronger digest for integrity and signatures, and Argon2/scrypt/bcrypt for passwords. Document any compatibility-only legacy use and suppress it through policy where appropriate.",
                "CWE-327",
                &["javascript", "typescript", "cryptography"],
            ),
            languages: &[Language::JavaScript, Language::TypeScript],
            pattern: r#"\b(?:createHash|createHmac)\s*\(\s*['"](?:md5|sha1)['"]\s*\)"#,
            start_guard: StartGuard::None,
            cwe: "CWE-327",
            positive_fixture: "const digest = crypto.createHash('md5').update(data).digest('hex');",
            negative_fixtures: &[
                "const digest = crypto.createHash('sha256').update(data).digest('hex');",
                "// crypto.createHash('sha1')",
                "const text = \"createHash('md5')\";",
            ],
        },
        RuleDefinition {
            metadata: base_rule(
                ids::PYTHON_SHELL_COMMAND,
                "OS shell command execution in Python",
                Severity::High,
                Confidence::High,
                "Detects os.system, os.popen and executable calls using the keyword argument shell=True (including imported aliases). Shell interpretation turns untrusted commands or arguments into command-injection vulnerabilities.",
                "Prefer subprocess with shell=False and an explicit argument list. If shell syntax is required, pass only constant command templates and validate or quote all dynamic values; avoid os.system and os.popen.",
                "CWE-78",
                &["python", "command-injection"],
            ),
            languages: &[Language::Python],
            pattern: r#"\bos\.(?:system|popen)\s*\(|\bshell\s*=\s*True\b"#,
            start_guard: StartGuard::None,
            cwe: "CWE-78",
            positive_fixture: "subprocess.run(command, shell=True, check=True)",
            negative_fixtures: &[
                "subprocess.run([\"ls\", \"-la\"], check=True)",
                "subprocess.run(command, shell=False)",
                "subprocess.run(\"shell=True\")",
                "os.getcwd()",
                "# os.system(command)",
                "text = \"os.system(command)\"",
            ],
        },
        RuleDefinition {
            metadata: base_rule(
                ids::PYTHON_DYNAMIC_CODE,
                "Dynamic code execution via eval or exec in Python",
                Severity::High,
                Confidence::Medium,
                "Detects Python eval and exec calls that execute strings as code. Dynamic execution of attacker-influenced data enables arbitrary code execution.",
                "Remove eval and exec where possible. Use ast.literal_eval for simple literals, explicit parsing or dispatch mappings for behavior, and ensure no untrusted input reaches code-execution builtins.",
                "CWE-95",
                &["python", "code-injection"],
            ),
            languages: &[Language::Python],
            pattern: r#"\b(?:eval|exec)\s*\("#,
            start_guard: StartGuard::NotMember,
            cwe: "CWE-95",
            positive_fixture: "result = eval(user_input)",
            negative_fixtures: &[
                "result = evaluate(expression)",
                "executor.submit(task)",
                "obj.eval(value)",
                "value = \"eval(user_input)\"",
                "'''\neval(user_input)\n'''",
            ],
        },
        RuleDefinition {
            metadata: base_rule(
                ids::PYTHON_TLS_DISABLED,
                "TLS certificate verification disabled in Python",
                Severity::High,
                Confidence::Medium,
                "Detects requests-style verify=False arguments and ssl._create_unverified_context usage. Both disable TLS certificate validation and permit man-in-the-middle attacks.",
                "Keep certificate verification enabled and configure a trusted CA bundle or client certificate for private services. Never disable verification in production endpoints.",
                "CWE-295",
                &["python", "tls"],
            ),
            languages: &[Language::Python],
            pattern: r#"\bverify\s*=\s*False\b\s*[,)]|\bssl\._create_unverified_context\s*\("#,
            start_guard: StartGuard::None,
            cwe: "CWE-295",
            positive_fixture: "response = requests.get(url, verify=False)",
            negative_fixtures: &[
                "response = requests.get(url, verify=True)",
                "verify = False",
                "context = ssl.create_default_context()",
                "# verify=False",
                "text = \"verify=False\"",
            ],
        },
        RuleDefinition {
            metadata: base_rule(
                ids::PYTHON_UNSAFE_DESERIALIZATION,
                "Unsafe Python deserialization of untrusted data",
                Severity::High,
                Confidence::Medium,
                "Detects pickle/cPickle loaders and yaml.load calls. Pickle data can execute arbitrary code during deserialization, and yaml.load is unsafe unless a safe loader is explicitly selected.",
                "Use JSON or another data-only format for untrusted input. For configuration YAML, use yaml.safe_load or an explicit SafeLoader; never unpickle data from untrusted or unauthenticated sources.",
                "CWE-502",
                &["python", "deserialization"],
            ),
            languages: &[Language::Python],
            pattern: r#"\b(?:pickle|cPickle)\.(?:loads?|Unpickler)\s*\(|\byaml\.load\s*\("#,
            start_guard: StartGuard::None,
            cwe: "CWE-502",
            positive_fixture: "data = pickle.loads(untrusted_bytes)",
            negative_fixtures: &[
                "data = json.loads(payload)",
                "config = yaml.safe_load(text)",
                "saved = pickle.dumps(value)",
                "data = yaml.load(text, Loader=yaml.SafeLoader)",
                "data = yaml.load(text, Loader=yaml.CSafeLoader)",
                "# pickle.loads(untrusted)",
                "text = \"pickle.loads(data)\"",
            ],
        },
    ]
}

/// Compiled rule set shared by detection and metadata queries.
#[derive(Debug)]
pub(crate) struct RuleSet {
    pub rules: Vec<CompiledRule>,
    pub catalog: RuleCatalog,
}

/// A rule definition paired with its compiled matcher.
#[derive(Debug)]
pub(crate) struct CompiledRule {
    pub metadata: RuleMetadata,
    pub languages: &'static [Language],
    pub regex: Regex,
    pub start_guard: StartGuard,
    pub cwe: &'static str,
}

static RULE_SET: OnceLock<RuleSet> = OnceLock::new();

pub(crate) fn compiled_rule_set() -> &'static RuleSet {
    RULE_SET.get_or_init(|| {
        let definitions = rule_definitions();
        let mut rules = Vec::with_capacity(definitions.len());
        for definition in definitions {
            let regex =
                Regex::new(definition.pattern).expect("built-in SAST detection regex must compile");
            rules.push(CompiledRule {
                metadata: definition.metadata,
                languages: definition.languages,
                regex,
                start_guard: definition.start_guard,
                cwe: definition.cwe,
            });
        }
        let catalog = RuleCatalog::new(rules.iter().map(|rule| rule.metadata.clone()).collect());
        RuleSet { rules, catalog }
    })
}

/// Shipped SAST rule metadata in stable identifier order.
pub fn rules() -> Vec<RuleMetadata> {
    compiled_rule_set()
        .rules
        .iter()
        .map(|rule| rule.metadata.clone())
        .collect()
}

/// Versioned rule catalogue for reports, APIs and documentation checks.
pub fn rule_catalog() -> RuleCatalog {
    compiled_rule_set().catalog.clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalogue_validates_and_ids_are_unique() {
        let catalog = rule_catalog();
        catalog.validate().unwrap();
        assert_eq!(catalog.rules.len(), 12);
        assert_eq!(
            catalog.rule_set_version,
            rss_core::version::RULE_SET_VERSION
        );
        for (index, rule) in catalog.rules.iter().enumerate() {
            assert_eq!(rule.category, FindingCategory::Sast);
            assert_eq!(rule.engine, ENGINE_NAME);
            assert_eq!(rule.rule_version, RULE_VERSION);
            assert!(!rule.description.is_empty());
            assert!(!rule.remediation.is_empty());
            assert!(rule
                .references
                .iter()
                .any(|reference| reference.starts_with("https://cwe.mitre.org/")));
            if index > 0 {
                assert!(catalog.rules[index - 1].id < rule.id);
            }
        }
    }

    #[test]
    fn every_definition_has_languages_cwe_and_samples() {
        for definition in rule_definitions() {
            assert!(!definition.languages.is_empty());
            assert!(definition.cwe.starts_with("CWE-"));
            assert!(!definition.positive_fixture.is_empty());
            assert!(!definition.negative_fixtures.is_empty());
            assert!(definition
                .metadata
                .references
                .iter()
                .any(|reference| reference.ends_with(".html")));
        }
    }

    #[test]
    fn every_pattern_compiles() {
        for definition in rule_definitions() {
            assert!(
                Regex::new(definition.pattern).is_ok(),
                "pattern for {} must compile",
                definition.id()
            );
        }
    }
}
