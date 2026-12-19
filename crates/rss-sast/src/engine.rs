//! Deterministic SAST engine for repository snapshots.
//!
//! Rules run on language-aware masked source lines. Findings contain file,
//! line and column evidence, bounded/redacted code snippets and stable CWE/rule
//! metadata. No project code, package manager or external analyzer is executed.

use async_trait::async_trait;
use rss_core::context::{ScanContext, ScanTarget};
use rss_core::engine::{Engine, EngineOutput, ScanInput};
use rss_core::error::{Result, RssError};
use rss_core::model::{Diagnostic, Evidence, Finding, Location, RuleMetadata};
use rss_core::redact::Redactor;
use rss_core::repository::{DiscoveredFileKind, SourceFile};

use crate::lexer::{Language, LineLexer, MaskedLine};
use crate::rules::{self, compiled_rule_set, ids, StartGuard, ENGINE_NAME};

/// Maximum number of findings emitted by one SAST run.
pub const MAX_SAST_FINDINGS: usize = 10_000;

/// Maximum characters retained in a redacted evidence line snippet.
pub const MAX_SNIPPET_CHARS: usize = 160;

/// Engine limitations included in every scan report when this engine runs.
pub const SAST_LIMITATIONS: &str = "SAST rules are deterministic, line-oriented regular-expression checks with lightweight comment/string masking; they cannot prove an application is free of vulnerabilities.\n\
Coverage is limited to the documented Rust, JavaScript/TypeScript and Python rules in docs/SAST_RULES.md; unsupported source languages are reported and not analyzed.\n\
Rules do not perform full parsing, AST analysis, type inference, interprocedural or multi-line data-flow/taint tracking, so obfuscated, split, aliased or multi-line constructs can be missed and benign use of flagged APIs can produce false positives.\n\
JavaScript regular-expression literals, template interpolation, JSX expressions, Python f-string expressions and complex nested string/comment syntax are not fully parsed.\n\
Findings require manual triage and data-flow confirmation; no project code, build script, package manager or external analyzer is executed.";

/// Deterministic static application security testing engine.
#[derive(Debug, Clone, Copy, Default)]
pub struct SastEngine;

impl SastEngine {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl Engine for SastEngine {
    fn name(&self) -> &'static str {
        ENGINE_NAME
    }

    fn description(&self) -> &'static str {
        "Deterministic language-aware SAST rules for Rust, JavaScript/TypeScript and Python source files."
    }

    fn rules(&self) -> Vec<RuleMetadata> {
        rules::rules()
    }

    fn applies_to(&self, target: &ScanTarget) -> bool {
        target.is_repository()
    }

    async fn analyze(&self, ctx: &ScanContext, input: &ScanInput) -> Result<EngineOutput> {
        ctx.checkpoint()?;
        let snapshot = input.snapshot().ok_or_else(|| {
            RssError::InvalidInput("sast engine requires a repository snapshot".into())
        })?;
        let redactor = ctx.redactor();
        let rule_set = compiled_rule_set();
        let mut output = EngineOutput::new();
        let mut findings: Vec<Finding> = Vec::new();
        let mut files_scanned = 0usize;
        let mut files_rust = 0usize;
        let mut files_javascript = 0usize;
        let mut files_typescript = 0usize;
        let mut files_python = 0usize;
        let mut unsupported_source_files = 0usize;
        let mut findings_truncated = false;

        'files: for file in &snapshot.files {
            ctx.checkpoint()?;
            if file.kind == DiscoveredFileKind::UnsupportedSource {
                unsupported_source_files += 1;
                continue;
            }
            if file.kind != DiscoveredFileKind::Source {
                continue;
            }
            let Some(language) = file.language.as_deref().and_then(Language::parse) else {
                continue;
            };
            files_scanned += 1;
            match language {
                Language::Rust => files_rust += 1,
                Language::JavaScript => files_javascript += 1,
                Language::TypeScript => files_typescript += 1,
                Language::Python => files_python += 1,
            }
            let remaining = MAX_SAST_FINDINGS.saturating_sub(findings.len());
            let (file_findings, truncated) = detect_in_text(
                &file.relative_path,
                &file.content,
                language,
                &redactor,
                None,
                remaining,
                &mut || ctx.checkpoint(),
            )?;
            findings.extend(file_findings);
            if truncated {
                findings_truncated = true;
                break 'files;
            }
        }

        if unsupported_source_files > 0 {
            output.diagnostics.push(
                Diagnostic::warning(
                    "sast.unsupported_source_files",
                    format!(
                        "{unsupported_source_files} recognized source file(s) use languages without implemented SAST rules; they were not analyzed by the sast engine"
                    ),
                )
                .with_engine(ENGINE_NAME),
            );
        }
        if findings_truncated {
            output.diagnostics.push(
                Diagnostic::warning(
                    "sast.findings_limit",
                    format!(
                        "SAST findings were capped at {MAX_SAST_FINDINGS}; additional matches were not reported"
                    ),
                )
                .with_engine(ENGINE_NAME),
            );
        }

        let finding_count = findings.len();
        output.findings = findings;
        output.metadata.insert(
            "sast.rules_evaluated".to_string(),
            rule_set.rules.len().to_string(),
        );
        output
            .metadata
            .insert("sast.files_scanned".to_string(), files_scanned.to_string());
        output
            .metadata
            .insert("sast.files_rust".to_string(), files_rust.to_string());
        output.metadata.insert(
            "sast.files_javascript".to_string(),
            files_javascript.to_string(),
        );
        output.metadata.insert(
            "sast.files_typescript".to_string(),
            files_typescript.to_string(),
        );
        output
            .metadata
            .insert("sast.files_python".to_string(), files_python.to_string());
        output.metadata.insert(
            "sast.unsupported_source_files_skipped".to_string(),
            unsupported_source_files.to_string(),
        );
        output
            .metadata
            .insert("sast.findings".to_string(), finding_count.to_string());
        output.metadata.insert(
            "sast.findings_truncated".to_string(),
            findings_truncated.to_string(),
        );
        output.metadata.insert(
            "sast.rule_set_version".to_string(),
            rss_core::version::RULE_SET_VERSION.to_string(),
        );
        output
            .metadata
            .insert("limitations".to_string(), SAST_LIMITATIONS.to_string());
        Ok(output)
    }
}

/// A deterministic match candidate before finding construction.
#[derive(Debug)]
struct Candidate {
    rule_index: usize,
    start: usize,
    end: usize,
    line: u32,
    column: u32,
}

/// Detect findings in one source file without executing or modifying it.
///
/// `only_rule` restricts matching to one rule identifier for per-rule unit
/// tests. `max_findings` bounds emitted findings; `truncated` is true when a
/// further match was suppressed by that bound.
pub(crate) fn detect_in_text(
    relative_path: &str,
    content: &str,
    language: Language,
    redactor: &Redactor,
    only_rule: Option<&str>,
    max_findings: usize,
    checkpoint: &mut dyn FnMut() -> Result<()>,
) -> Result<(Vec<Finding>, bool)> {
    let rule_set = compiled_rule_set();
    let mut lexer = LineLexer::new(language);
    let mut findings = Vec::new();
    let mut truncated = false;

    for (line_index, raw_line) in content.lines().enumerate() {
        checkpoint()?;
        let line_number = u32::try_from(line_index + 1).unwrap_or(u32::MAX);
        let masked = lexer.mask_line(raw_line);
        let mut candidates: Vec<Candidate> = Vec::new();

        for (rule_index, rule) in rule_set.rules.iter().enumerate() {
            if !rule.languages.contains(&language) {
                continue;
            }
            if let Some(only) = only_rule {
                if rule.metadata.id != only {
                    continue;
                }
            }
            for matched in rule.regex.find_iter(&masked.text) {
                if matched.start() == matched.end() {
                    continue;
                }
                if !masked.is_code_at(matched.start()) {
                    continue;
                }
                if rule.start_guard == StartGuard::NotMember
                    && preceded_by_member(&masked.text, matched.start())
                {
                    continue;
                }
                if suppressed_by_context(
                    &rule.metadata.id,
                    matched.as_str(),
                    matched.start(),
                    &masked,
                ) {
                    continue;
                }
                candidates.push(Candidate {
                    rule_index,
                    start: matched.start(),
                    end: matched.end(),
                    line: line_number,
                    column: column_at(raw_line, matched.start()),
                });
            }
        }

        candidates.sort_by(|left, right| {
            left.start
                .cmp(&right.start)
                .then_with(|| left.end.cmp(&right.end))
                .then_with(|| {
                    rule_set.rules[left.rule_index]
                        .metadata
                        .id
                        .cmp(&rule_set.rules[right.rule_index].metadata.id)
                })
        });
        candidates.dedup_by(|left, right| {
            left.rule_index == right.rule_index
                && left.start == right.start
                && left.end == right.end
        });

        let redacted_line = if candidates.is_empty() {
            None
        } else {
            Some(redactor.redact_text(raw_line))
        };
        for candidate in candidates {
            if findings.len() >= max_findings {
                truncated = true;
                break;
            }
            let rule = &rule_set.rules[candidate.rule_index];
            let location = Location::File {
                path: relative_path.to_string(),
                start_line: Some(candidate.line),
                end_line: Some(candidate.line),
                column: Some(candidate.column),
            };
            let snippet = truncate_snippet(&sanitize_snippet(
                redacted_line.as_deref().unwrap_or_default(),
            ));
            let evidence = Evidence::new(format!(
                "Pattern-based {} finding in {} source; review the flagged line and verify data flow manually.",
                rule.metadata.title,
                language.as_str()
            ))
            .with_snippet(snippet)
            .with_attribute("language", language.as_str())
            .with_attribute("cwe", rule.cwe)
            .with_attribute("detection", "language_aware_regex")
            .with_attribute("rule_version", rule.metadata.rule_version.clone());
            findings.push(Finding::from_rule(&rule.metadata, location, evidence, None));
        }
        if truncated {
            break;
        }
    }

    Ok((findings, truncated))
}

fn preceded_by_member(text: &str, start: usize) -> bool {
    if start == 0 {
        return false;
    }
    let Some(previous) = text.as_bytes().get(start - 1) else {
        return false;
    };
    previous.is_ascii_alphanumeric() || matches!(*previous, b'_' | b'$' | b'.')
}

fn suppressed_by_context(
    rule_id: &str,
    matched: &str,
    match_start: usize,
    masked: &MaskedLine,
) -> bool {
    let match_end = match_start.saturating_add(matched.len());
    // yaml.load with an explicit safe loader inside the same call is a common
    // safe pattern; suppress it. Loader names in string literals do not
    // suppress detection.
    if rule_id == ids::PYTHON_UNSAFE_DESERIALIZATION && matched.starts_with("yaml.load") {
        return python_yaml_load_has_safe_loader(masked, match_end);
    }
    false
}

/// Check whether the balanced argument list of a Python `yaml.load` call
/// contains an explicit safe loader in executable code.
fn python_yaml_load_has_safe_loader(masked: &MaskedLine, args_start: usize) -> bool {
    let code = masked.code_text();
    let bytes = code.as_bytes();
    let mut depth = 1usize;
    let mut args_end = bytes.len();
    for (offset, byte) in bytes[args_start..].iter().enumerate() {
        match *byte {
            b'(' => depth += 1,
            b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    args_end = args_start + offset;
                    break;
                }
            }
            _ => {}
        }
    }
    let args = &code[args_start..args_end];
    ["SafeLoader", "CSafeLoader", "BaseLoader"]
        .iter()
        .any(|loader| args.contains(loader))
}

fn sanitize_snippet(line: &str) -> String {
    line.trim()
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect()
}

fn truncate_snippet(text: &str) -> String {
    let mut output = String::new();
    for (count, ch) in text.chars().enumerate() {
        if count >= MAX_SNIPPET_CHARS {
            output.push_str("...");
            break;
        }
        output.push(ch);
    }
    output
}

fn column_at(line: &str, byte_offset: usize) -> u32 {
    let clamped = byte_offset.min(line.len());
    let characters = line
        .get(..clamped)
        .map(|prefix| prefix.chars().count())
        .unwrap_or(clamped);
    u32::try_from(characters + 1).unwrap_or(u32::MAX)
}

/// Convenience helper for callers that already hold a `SourceFile`.
pub fn scan_source_file(file: &SourceFile) -> Result<Vec<Finding>> {
    let language = file
        .language
        .as_deref()
        .and_then(Language::parse)
        .ok_or_else(|| {
            RssError::InvalidInput("source file has no supported SAST language".into())
        })?;
    let redactor = Redactor::new();
    detect_in_text(
        &file.relative_path,
        &file.content,
        language,
        &redactor,
        None,
        MAX_SAST_FINDINGS,
        &mut || Ok(()),
    )
    .map(|(findings, _)| findings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::rule_definitions;
    use rss_core::config::Config;
    use rss_core::context::ScanRequest;
    use rss_core::model::{Confidence, DiagnosticLevel, FindingCategory, Severity};
    use rss_core::repository::RepositorySnapshot;
    use std::path::PathBuf;
    use std::sync::Arc;

    fn detect(language: Language, content: &str, only_rule: Option<&str>) -> Vec<Finding> {
        let redactor = Redactor::new();
        detect_in_text(
            "src/fixture",
            content,
            language,
            &redactor,
            only_rule,
            MAX_SAST_FINDINGS,
            &mut || Ok(()),
        )
        .unwrap()
        .0
    }

    fn context(config: Config) -> ScanContext {
        ScanContext::new(
            "scan-sast-test",
            &ScanRequest::repository("fixture"),
            config,
            rss_core::CancellationToken::new(),
        )
        .unwrap()
    }

    #[test]
    fn every_rule_has_isolated_positive_and_negative_detection() {
        for definition in rule_definitions() {
            let rule_id = definition.id();
            for language in definition.languages {
                let positive = detect(*language, definition.positive_fixture, Some(rule_id));
                assert!(
                    !positive.is_empty(),
                    "rule {rule_id} positive fixture did not match for {}",
                    language.as_str()
                );
                for finding in &positive {
                    assert_eq!(finding.rule_id, rule_id);
                    assert_eq!(finding.category, FindingCategory::Sast);
                    assert_eq!(finding.severity, definition.metadata.severity);
                    assert_eq!(finding.confidence, definition.metadata.confidence);
                    assert_eq!(finding.rule_version, "1.0.0");
                    assert_eq!(
                        finding.evidence.attributes.get("language"),
                        Some(&language.as_str().to_string())
                    );
                    assert_eq!(
                        finding.evidence.attributes.get("cwe"),
                        Some(&definition.cwe.to_string())
                    );
                    assert!(matches!(finding.location, Location::File { .. }));
                    assert!(!finding.evidence.snippets.is_empty());
                }
                for negative in definition.negative_fixtures {
                    let findings = detect(*language, negative, Some(rule_id));
                    assert!(
                        findings.is_empty(),
                        "rule {rule_id} negative fixture matched for {}: {negative:?}",
                        language.as_str()
                    );
                }
            }
        }
    }

    #[test]
    fn severity_and_confidence_cover_expected_buckets() {
        let catalog = rules::rule_catalog();
        assert_eq!(catalog.rules.len(), 12);
        assert!(catalog
            .rules
            .iter()
            .any(|rule| rule.severity == Severity::High));
        assert!(catalog
            .rules
            .iter()
            .any(|rule| rule.severity == Severity::Medium));
        assert!(catalog
            .rules
            .iter()
            .any(|rule| rule.severity == Severity::Low));
        assert!(catalog
            .rules
            .iter()
            .any(|rule| rule.confidence == Confidence::High));
        assert!(catalog
            .rules
            .iter()
            .any(|rule| rule.confidence == Confidence::Medium));
    }

    #[test]
    fn locations_line_columns_and_ids_are_deterministic() {
        let content = "// Command::new(\"sh\")\nlet x = 1;\n    let _ = Command::new(\"bash\").arg(\"-c\").arg(cmd);\n";
        let first = detect(Language::Rust, content, None);
        let second = detect(Language::Rust, content, None);
        assert_eq!(first, second);
        assert_eq!(first.len(), 1);
        let finding = &first[0];
        assert_eq!(finding.rule_id, ids::RUST_SHELL_COMMAND);
        match &finding.location {
            Location::File {
                path,
                start_line,
                end_line,
                column,
            } => {
                assert_eq!(path, "src/fixture");
                assert_eq!(*start_line, Some(3));
                assert_eq!(*end_line, Some(3));
                assert_eq!(*column, Some(13));
            }
            other => panic!("expected file location, got {other:?}"),
        }
        assert!(finding.id.starts_with("RSS-SAST-"));
        assert!(finding
            .references
            .iter()
            .any(|reference| reference.contains("cwe.mitre.org/data/definitions/78")));
        assert!(finding.evidence.snippets[0].contains("Command::new"));
    }

    #[test]
    fn comments_strings_and_multiline_docstrings_do_not_match() {
        let rust = r##"
// unsafe { }
/* Command::new("sh")
   danger_accept_invalid_certs(true) */
let text = r#"eval(x) unsafe { } Sha1::new()"#;
let note = "Command::new(\"sh\")";
"##;
        assert!(detect(Language::Rust, rust, None).is_empty());

        let js = r#"
// eval(x)
/* element.innerHTML = x */
const a = "eval(x)";
const b = `rejectUnauthorized: false
eval(x)`;
const c = 'document.write(x)';
"#;
        assert!(detect(Language::JavaScript, js, None).is_empty());

        let python = r#"
"""This docstring mentions:
os.system(cmd)
eval(x)
verify=False
pickle.loads(data)
"""
# eval(x)
text = "os.system(cmd)"
"#;
        assert!(detect(Language::Python, python, None).is_empty());
    }

    #[test]
    fn reviewed_false_positives_and_aliased_shell_are_handled() {
        let rust = r#"
pub const DESCRIPTION: &str = "
Command::new(\"sh\")
unsafe { }
Sha1::new()
";
"#;
        assert!(detect(Language::Rust, rust, None).is_empty());

        let typescript = "interface Props {\n  dangerouslySetInnerHTML?: string;\n}\n";
        assert!(detect(Language::TypeScript, typescript, None).is_empty());

        let python_assignment = "verify = False\n";
        assert!(detect(Language::Python, python_assignment, None).is_empty());

        let aliased_shell = "sp.run(command, shell=True)\n";
        let findings = detect(Language::Python, aliased_shell, None);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, ids::PYTHON_SHELL_COMMAND);

        let yaml_cross_call = "a = yaml.load(text); helper(yaml.SafeLoader)\n";
        let findings = detect(Language::Python, yaml_cross_call, None);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, ids::PYTHON_UNSAFE_DESERIALIZATION);
    }

    #[test]
    fn evidence_snippets_are_bounded_redacted_and_control_char_clean() {
        let line = format!(
            "eval(\"AKIAIOSFODNN7EXAMPLE\");\u{001b}[31m{}",
            "x".repeat(300)
        );
        let findings = detect(Language::JavaScript, &line, None);
        assert_eq!(findings.len(), 1);
        let snippet = &findings[0].evidence.snippets[0];
        assert!(!snippet.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(snippet.contains("[REDACTED:"));
        assert!(!snippet.contains('\u{001b}'));
        assert!(snippet.chars().count() <= MAX_SNIPPET_CHARS + 3);
        assert!(snippet.ends_with("..."));
    }

    #[test]
    fn finding_cap_truncates_and_reports() {
        let content = "eval(a);\neval(b);\neval(c);\n";
        let redactor = Redactor::new();
        let (findings, truncated) = detect_in_text(
            "app.js",
            content,
            Language::JavaScript,
            &redactor,
            None,
            2,
            &mut || Ok(()),
        )
        .unwrap();
        assert_eq!(findings.len(), 2);
        assert!(truncated);
    }

    #[tokio::test]
    async fn engine_reports_metadata_unsupported_sources_and_cancellation() {
        let engine = SastEngine::new();
        assert_eq!(engine.name(), "sast");
        assert_eq!(engine.rules().len(), 12);
        assert!(engine.applies_to(&ScanTarget::repository("repo")));
        assert!(!engine.applies_to(&ScanTarget::url("https://example.com")));

        let mut snapshot = RepositorySnapshot::new(PathBuf::from("/tmp/repo"));
        snapshot.files.push(SourceFile::new(
            "src/main.rs",
            "fn main() { unsafe { } }\n",
            DiscoveredFileKind::Source,
            Some("rust".into()),
            None,
        ));
        snapshot.files.push(SourceFile::new(
            "service/main.go",
            "package main\n",
            DiscoveredFileKind::UnsupportedSource,
            Some("go".into()),
            None,
        ));
        let ctx = context(Config::default());
        let output = engine
            .analyze(&ctx, &ScanInput::repository(Arc::new(snapshot.clone())))
            .await
            .unwrap();
        assert_eq!(output.findings.len(), 1);
        assert_eq!(output.findings[0].rule_id, ids::RUST_UNSAFE_CODE);
        assert_eq!(
            output
                .metadata
                .get("sast.files_scanned")
                .map(String::as_str),
            Some("1")
        );
        assert_eq!(
            output.metadata.get("sast.files_rust").map(String::as_str),
            Some("1")
        );
        assert_eq!(
            output
                .metadata
                .get("sast.unsupported_source_files_skipped")
                .map(String::as_str),
            Some("1")
        );
        assert!(output.metadata.contains_key("limitations"));
        assert!(output.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == "sast.unsupported_source_files"
                && diagnostic.level == DiagnosticLevel::Warning
                && diagnostic.engine.as_deref() == Some("sast")
        }));

        let empty_ctx = context(Config::default());
        assert!(engine
            .analyze(&empty_ctx, &ScanInput::empty())
            .await
            .is_err());

        let cancelled_ctx = context(Config::default());
        cancelled_ctx.cancellation.cancel();
        let error = engine
            .analyze(&cancelled_ctx, &ScanInput::repository(Arc::new(snapshot)))
            .await
            .unwrap_err();
        assert!(matches!(error, RssError::Cancelled));
    }
}
