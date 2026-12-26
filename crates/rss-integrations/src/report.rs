//! Redacted issue bodies, check descriptions and webhook payloads.

use rss_core::model::{Finding, ScanReport};
use rss_core::Redactor;
use serde_json::{json, Value};

fn clean_inline(text: &str, max_chars: usize) -> String {
    let mut output = String::new();
    for character in text.chars() {
        if output.chars().count() >= max_chars {
            break;
        }
        if character.is_control() {
            output.push_str(&format!("\\u{{{:x}}}", character as u32));
        } else {
            output.push(character);
        }
    }
    output
}

fn clean_block(text: &str, max_chars: usize) -> String {
    let mut output = String::new();
    for character in text.chars() {
        if output.chars().count() >= max_chars {
            output.push_str("\n[truncated]");
            break;
        }
        match character {
            '\n' | '\t' => output.push(character),
            c if c.is_control() => output.push_str(&format!("\\u{{{:x}}}", c as u32)),
            c => output.push(c),
        }
    }
    output
}

fn redacted_finding(finding: &Finding) -> Finding {
    let mut copy = finding.clone();
    copy.redact_in_place(&Redactor::new());
    copy
}

/// Render a redacted GitHub issue title for one finding (max 256 chars).
pub fn render_github_issue_title(report: &ScanReport, finding: &Finding) -> String {
    let _ = report;
    let finding = redacted_finding(finding);
    let title = format!(
        "[RSS][{}] {} ({})",
        finding.severity.as_str(),
        finding.title,
        finding.rule_id
    );
    clean_inline(&title, 256)
}

/// Render a redacted GitLab issue title for one finding (max 256 chars).
pub fn render_gitlab_issue_title(report: &ScanReport, finding: &Finding) -> String {
    let finding = redacted_finding(finding);
    let title = format!(
        "[RSS][{}] {} ({})",
        finding.severity.as_str(),
        finding.title,
        finding.rule_id
    );
    let _ = report;
    clean_inline(&title, 256)
}

fn issue_body(finding: &Finding, report: &ScanReport) -> String {
    let finding = redacted_finding(finding);
    let redactor = Redactor::new();
    let target = redactor.redact_text(&match &report.target {
        rss_core::context::ScanTarget::Repository { path } => format!("repository: {path}"),
        rss_core::context::ScanTarget::Url { url } => format!("url: {url}"),
    });
    let mut references = String::new();
    for reference in &finding.references {
        let safe = redactor.redact_text(reference);
        references.push_str(&format!("- {}\n", clean_inline(&safe, 512)));
    }
    if references.is_empty() {
        references.push_str("- None\n");
    }
    let marker = format!("rss-finding:{}", finding.id);
    let body = format!(
        "## Rust Security Scanner finding\n\n\
         - **Rule:** `{rule}`\n\
         - **Severity:** {severity}\n\
         - **Confidence:** {confidence}\n\
         - **Category:** {category}\n\
         - **Location:** `{location}`\n\
         - **Scan:** `{scan_id}`\n\
         - **Target:** {target}\n\
         - **Finding ID:** `{finding_id}`\n\n\
         ### Summary\n\n{summary}\n\n\
         ### Description\n\n{description}\n\n\
         ### Remediation\n\n{remediation}\n\n\
         ### References\n\n{references}\n\
         ---\n\
         Reported by Rust Security Scanner. Deterministic findings may include false positives; validate before changing code.\n\n\
         <!-- {marker} -->\n",
        rule = finding.rule_id,
        severity = finding.severity.as_str(),
        confidence = finding.confidence.as_str(),
        category = finding.category.as_str(),
        location = clean_inline(&finding.location.display(), 512),
        scan_id = clean_inline(&report.scan_id, 128),
        target = clean_inline(&target, 512),
        finding_id = clean_inline(&finding.id, 128),
        summary = clean_block(&finding.evidence.summary, 4_000),
        description = clean_block(&finding.description, 4_000),
        remediation = clean_block(&finding.remediation, 4_000),
        references = references,
    );
    clean_block(&body, 50_000)
}

/// Render a redacted GitHub issue body with a dedup marker.
pub fn render_github_issue_body(report: &ScanReport, finding: &Finding) -> String {
    issue_body(finding, report)
}

/// Render a redacted GitLab issue body with a dedup marker.
pub fn render_gitlab_issue_body(report: &ScanReport, finding: &Finding) -> String {
    issue_body(finding, report)
}

/// Render a short redacted check description (max 140 chars, GitHub limit).
pub fn render_status_description(report: &ScanReport) -> String {
    let finding_count = report.findings.len();
    let description = format!(
        "RSS scan {}: {} ({} findings: {} critical, {} high)",
        report.scan_id, report.status, finding_count, report.summary.critical, report.summary.high
    );
    clean_inline(&Redactor::new().redact_text(&description), 140)
}

/// Build a bounded, redacted webhook payload for a completed scan report.
///
/// Evidence snippets are deliberately omitted: webhooks carry finding metadata
/// and redacted evidence summaries only.
pub fn render_webhook_payload(report: &ScanReport) -> Value {
    let redactor = Redactor::new();
    let mut findings = Vec::new();
    for finding in report.findings.iter().take(200) {
        let finding = redacted_finding(finding);
        findings.push(json!({
            "id": finding.id,
            "rule_id": finding.rule_id,
            "severity": finding.severity.as_str(),
            "confidence": finding.confidence.as_str(),
            "category": finding.category.as_str(),
            "status": finding.status.as_str(),
            "title": finding.title,
            "description": finding.description,
            "location": finding.location,
            "evidence_summary": finding.evidence.summary,
            "attributes": finding.evidence.attributes,
            "remediation": finding.remediation,
            "references": finding.references,
        }));
    }
    let target = match &report.target {
        rss_core::context::ScanTarget::Repository { path } => {
            json!({ "kind": "repository", "display": redactor.redact_text(path) })
        }
        rss_core::context::ScanTarget::Url { url } => {
            json!({ "kind": "url", "display": redactor.redact_url(url) })
        }
    };
    json!({
        "schema_version": report.schema_version,
        "event": "scan.completed",
        "scan_id": redactor.redact_text(&report.scan_id),
        "status": report.status.as_str(),
        "tool": &report.tool,
        "target": target,
        "summary": &report.summary,
        "findings_total": report.findings.len(),
        "findings": findings,
        "findings_truncated": report.findings.len() > 200,
        "limitations": &report.limitations,
    })
}
