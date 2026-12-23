//! HTML report generation.
//!
//! Renders a redacted `ScanReport` as a standalone, self-contained HTML
//! document (no scripts, no external resources, no cookies). Every value
//! derived from scan data — including file paths, rule titles, URLs,
//! diagnostics and metadata — passes through context-aware escaping before
//! it enters the document, so untrusted repository content can neither break
//! out of the markup nor inject active content.

use std::fmt::Write as _;

use rss_core::model::ScanReport;
use rss_core::ScanTarget;

/// Escape text for HTML element content. Single quotes are also escaped so
/// text can never terminate an attribute in case of a template mistake.
/// Control characters other than tab, newline and carriage return are
/// replaced with their hexadecimal escape so terminal-control sequences
/// cannot reach browsers.
pub fn escape_text(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#x27;"),
            '\t' | '\n' | '\r' => escaped.push(character),
            c if c.is_control() => {
                let _ = write!(escaped, "\\u{{{:x}}}", c as u32);
            }
            c => escaped.push(c),
        }
    }
    escaped
}

/// Escape text for use inside a double-quoted attribute value: text escaping
/// plus double quotes, so the value can never terminate the attribute.
pub fn escape_attr(value: &str) -> String {
    escape_text(value).replace('"', "&quot;")
}

/// Render the scan report as a standalone HTML document.
pub fn render(report: &ScanReport) -> String {
    let mut document = String::with_capacity(8_192 + report.findings.len() * 512);
    document.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    let _ = writeln!(
        document,
        "<title>{} — scan {}</title>",
        escape_text(&report.tool.name),
        escape_text(&report.scan_id)
    );
    document.push_str(
        "<style>\n:root { color-scheme: light dark; }\nbody { font-family: system-ui, sans-serif; margin: 2rem auto; max-width: 72rem; padding: 0 1rem; line-height: 1.45; }\ntable { border-collapse: collapse; width: 100%; margin: 1rem 0; }\nth, td { border: 1px solid rgba(128,128,128,.4); padding: .35rem .5rem; text-align: left; vertical-align: top; }\nth { background: rgba(128,128,128,.12); }\n.sev-critical, .sev-high { color: #b3261e; font-weight: 600; }\n.sev-medium { color: #9a6b00; font-weight: 600; }\nfooter { margin-top: 2rem; font-size: .85rem; opacity: .75; }\ncode { overflow-wrap: anywhere; }\n</style>\n</head>\n<body>\n",
    );

    let _ = write!(
        document,
        "<h1>{} {} — scan report</h1>\n<table>\n<tbody>\n",
        escape_text(&report.tool.name),
        escape_text(&report.tool.version)
    );
    summary_row(&mut document, "Scan ID", &report.scan_id);
    summary_row(&mut document, "Schema version", &report.schema_version);
    summary_row(&mut document, "Status", &report.status.to_string());
    summary_row(&mut document, "Target", &target_display(&report.target));
    summary_row(&mut document, "Started", &report.started_at);
    summary_row(&mut document, "Completed", &report.completed_at);
    let _ = writeln!(
        document,
        "<tr><th>Duration</th><td>{} ms</td></tr>",
        report.duration_ms
    );
    document.push_str("</tbody>\n</table>\n");

    let summary = &report.summary;
    let _ = write!(
        document,
        "<h2>Summary</h2>\n<p>{} finding(s): <span class=\"sev-critical\">{} critical</span>, <span class=\"sev-high\">{} high</span>, <span class=\"sev-medium\">{} medium</span>, {} low, {} informational. Engines completed: {}, with errors: {}, skipped: {}.</p>\n",
        summary.total,
        summary.critical,
        summary.high,
        summary.medium,
        summary.low,
        summary.informational,
        summary.engines_completed,
        summary.engines_with_errors,
        summary.engines_skipped
    );

    document.push_str("<h2>Engines</h2>\n<table>\n<tr><th>Engine</th><th>Version</th><th>Status</th><th>Findings</th><th>Message</th></tr>\n");
    for engine in &report.engines {
        let _ = writeln!(
            document,
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            escape_text(&engine.engine),
            escape_text(&engine.version),
            escape_text(&engine.status.to_string()),
            engine.findings_count,
            engine
                .message
                .as_deref()
                .map(escape_text)
                .unwrap_or_else(|| "—".to_string())
        );
    }
    document.push_str("</table>\n");

    document.push_str("<h2>Findings</h2>\n");
    if report.findings.is_empty() {
        document.push_str("<p>No findings were reported for this scan.</p>\n");
    } else {
        document.push_str("<table>\n<tr><th>Severity</th><th>Rule</th><th>Category</th><th>Title</th><th>Location</th><th>Evidence</th><th>Remediation</th></tr>\n");
        for finding in &report.findings {
            let _ = writeln!(
                document,
                "<tr><td class=\"sev-{}\">{}</td><td><code>{}</code></td><td>{}</td><td>{}</td><td><code>{}</code></td><td>{}{}</td><td>{}</td></tr>",
                escape_text(&finding.severity.to_string()),
                escape_text(&finding.severity.to_string()),
                escape_text(&finding.rule_id),
                escape_text(&finding.category.to_string()),
                escape_text(&finding.title),
                escape_text(&finding.location.display()),
                escape_text(&finding.evidence.summary),
                evidence_snippets(&finding.evidence.snippets),
                escape_text(&finding.remediation)
            );
        }
        document.push_str("</table>\n");
    }

    document.push_str("<h2>Diagnostics</h2>\n");
    if report.diagnostics.is_empty() {
        document.push_str("<p>None.</p>\n");
    } else {
        document.push_str("<ul>\n");
        for diagnostic in &report.diagnostics {
            let engine = diagnostic
                .engine
                .as_deref()
                .map(|value| format!(" [{}]", escape_text(value)))
                .unwrap_or_default();
            let _ = writeln!(
                document,
                "<li><code>{}</code> ({}{}): {}</li>",
                escape_text(&diagnostic.code),
                escape_text(&diagnostic.level.to_string()),
                engine,
                escape_text(&diagnostic.message)
            );
        }
        document.push_str("</ul>\n");
    }

    document.push_str("<h2>Limitations</h2>\n<ul>\n");
    for limitation in &report.limitations {
        let _ = writeln!(document, "<li>{}</li>", escape_text(limitation));
    }
    document.push_str("</ul>\n");

    let _ = write!(
        document,
        "<footer>Generated by {} {} · schema_version {} · a clean scan does not prove an application is secure.</footer>\n</body>\n</html>\n",
        escape_text(&report.tool.name),
        escape_text(&report.tool.version),
        escape_text(&report.schema_version)
    );
    document
}

fn summary_row(document: &mut String, label: &str, value: &str) {
    let _ = writeln!(
        document,
        "<tr><th>{}</th><td><code>{}</code></td></tr>",
        escape_text(label),
        escape_text(value)
    );
}

fn evidence_snippets(snippets: &[String]) -> String {
    if snippets.is_empty() {
        return String::new();
    }
    let mut rendered = String::from("<ul>");
    for snippet in snippets {
        let _ = write!(rendered, "<li><code>{}</code></li>", escape_text(snippet));
    }
    rendered.push_str("</ul>");
    rendered
}

fn target_display(target: &ScanTarget) -> String {
    match target {
        ScanTarget::Repository { path } => format!("repository: {path}"),
        ScanTarget::Url { url } => format!("url: {url}"),
    }
}

#[cfg(test)]
mod tests {
    use rss_core::model::{Location, ScanStatus, ScanSummary, ToolInfo};

    fn empty_report() -> ScanReport {
        ScanReport {
            schema_version: rss_core::version::SCHEMA_VERSION.to_string(),
            scan_id: "scan-test".into(),
            tool: ToolInfo::default(),
            target: rss_core::ScanTarget::repository("fixture"),
            status: ScanStatus::Completed,
            started_at: "2026-01-01T00:00:00Z".into(),
            completed_at: "2026-01-01T00:00:01Z".into(),
            duration_ms: 1_000,
            engines: Vec::new(),
            summary: ScanSummary::default(),
            findings: Vec::new(),
            diagnostics: Vec::new(),
            dependencies: Vec::new(),
            metadata: std::collections::BTreeMap::new(),
            limitations: Vec::new(),
        }
    }

    use super::*;
    use rss_core::model::{Confidence, Evidence, Finding, FindingCategory, RuleMetadata, Severity};

    fn finding(location: Location, evidence: &str) -> Finding {
        let rule = RuleMetadata::new(
            "RSS-TEST-001",
            "Synthetic <rule> & \"title\"",
            FindingCategory::Sast,
            Severity::High,
            Confidence::High,
            "Description with <tags> & \"quotes\"",
            "Remediation",
        )
        .with_engine("test");
        Finding::from_rule(
            &rule,
            location,
            Evidence::new(evidence).with_snippet("let s = \"<script>\";"),
            None,
        )
    }

    fn report(findings: Vec<Finding>) -> ScanReport {
        let mut report = empty_report();
        report.status = ScanStatus::Completed;
        report.findings = findings;
        report
    }

    #[test]
    fn text_escaping_neutralizes_markup() {
        assert_eq!(escape_text("a<b>c&d"), "a&lt;b&gt;c&amp;d");
        assert_eq!(escape_text("plain"), "plain");
        assert_eq!(escape_text("tab\tkept"), "tab\tkept");
        assert_eq!(escape_text("ctl\u{1}gone"), "ctl\\u{1}gone");
    }

    #[test]
    fn attr_escaping_never_terminates_attributes() {
        assert_eq!(
            escape_attr("onmouseover=\"evil\""),
            "onmouseover=&quot;evil&quot;"
        );
        assert_eq!(escape_attr("it's"), "it&#x27;s");
    }

    #[test]
    fn hostile_location_and_evidence_are_escaped() {
        let hostile = report(vec![
            finding(
                Location::File {
                    path: "src/\" onclick=\"evil()\" <script>.rs".into(),
                    start_line: Some(1),
                    end_line: Some(1),
                    column: None,
                },
                "<script>alert('xss')</script>",
            ),
            finding(
                Location::Url {
                    url: "https://example.test/x?q=<script>".into(),
                },
                "evidence & <b>",
            ),
        ]);
        let html = render(&hostile);
        assert!(!html.contains("<script>"), "raw script tag leaked");
        assert!(!html.contains("alert('xss')"));
        assert!(!html.contains("onclick=\"evil()\""));
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("&quot;"));
    }

    #[test]
    fn hostile_metadata_is_escaped() {
        let mut report = report(Vec::new());
        report.scan_id = "scan-<img src=x onerror=alert(1)>".into();
        report
            .metadata
            .insert("key".into(), "value with <b>markup</b> & quotes".into());
        let html = render(&report);
        assert!(!html.contains("<img src=x"));
        assert!(!html.contains("<b>markup</b>"));
    }

    #[test]
    fn document_is_complete_and_self_contained() {
        let html = render(&report(vec![finding(
            Location::file("src/lib.rs", Some(3)),
            "evidence",
        )]));
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(html.ends_with("</html>\n"));
        assert!(!html.contains("<script"));
        assert!(!html.contains("http-equiv"));
        for section in [
            "Summary",
            "Engines",
            "Findings",
            "Diagnostics",
            "Limitations",
        ] {
            assert!(
                html.contains(&format!("<h2>{section}</h2>")),
                "missing {section}"
            );
        }
        assert!(html.contains("RSS-TEST-001"));
        assert!(html.contains("src/lib.rs:3"));
    }

    #[test]
    fn rendering_is_deterministic() {
        let first = render(&report(vec![finding(
            Location::file("src/lib.rs", Some(3)),
            "evidence",
        )]));
        let second = render(&report(vec![finding(
            Location::file("src/lib.rs", Some(3)),
            "evidence",
        )]));
        assert_eq!(first, second);
    }
}
