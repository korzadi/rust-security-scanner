//! Centralized secret fingerprinting, masking and redaction.
//!
//! All output paths (terminal, logs, reports, storage, API and MCP) are expected
//! to pass sensitive text through this module. Redaction never reveals a full
//! secret value; a truncated SHA-256 fingerprint is retained for correlation.

use std::io::{self, Write};
use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Prefix used for every redaction marker.
pub const REDACTION_PREFIX: &str = "[REDACTED:";

struct Pattern {
    label: &'static str,
    regex: Regex,
}

struct PatternSet {
    patterns: Vec<Pattern>,
}

fn pattern_set() -> &'static PatternSet {
    static SET: OnceLock<PatternSet> = OnceLock::new();
    SET.get_or_init(|| {
        let specs: Vec<(&'static str, &'static str)> = vec![
            (
                "private_key",
                r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            ),
            (
                "url_credentials",
                r"(?i)([a-z][a-z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@",
            ),
            (
                "query_param",
                r"(?i)([?&](?:access_token|id_token|refresh_token|token|api_key|apikey|key|secret|password|passwd|auth|session|sig|signature)=)([^&\s#]+)",
            ),
            ("aws_access_key", r"\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b"),
            (
                "github_token",
                r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b",
            ),
            ("github_pat", r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
            ("gitlab_token", r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
            ("slack_token", r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
            (
                "stripe_key",
                r"\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b",
            ),
            ("google_api_key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
            (
                "jwt",
                r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
            ),
            ("bearer_token", r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{12,}"),
            (
                "assignment",
                r#"(?i)\b(password|passwd|pwd|secret|client[_-]?secret|api[_-]?key|access[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|token|private[_-]?key)\b(\s*[:=]\s*)(?:"([^"\r\n]{6,})"|'([^'\r\n]{6,})'|([^\s'",;]{6,}))"#,
            ),
        ];
        let patterns = specs
            .into_iter()
            .map(|(label, source)| Pattern {
                label,
                regex: Regex::new(source).expect("built-in redaction regex must compile"),
            })
            .collect();
        PatternSet { patterns }
    })
}

/// Stateless redactor and fingerprint helper.
#[derive(Debug, Clone, Copy, Default)]
pub struct Redactor;

impl Redactor {
    /// Create a redactor handle.
    pub fn new() -> Self {
        Self
    }

    /// Deterministic truncated fingerprint of a sensitive value.
    ///
    /// Format: `sha256:<16 lowercase hex characters>`.
    pub fn fingerprint(&self, value: &str) -> String {
        fingerprint(value)
    }

    /// Create a redaction marker for a value without exposing it.
    pub fn marker(&self, kind: &str, value: &str) -> String {
        format!("{REDACTION_PREFIX}{kind}:{}]", fingerprint(value))
    }

    /// Redact all recognized credential patterns in free-form text.
    pub fn redact_text(&self, text: &str) -> String {
        let mut output = text.to_string();
        for pattern in &pattern_set().patterns {
            output = match pattern.label {
                "url_credentials" => pattern
                    .regex
                    .replace_all(&output, |caps: &regex::Captures<'_>| {
                        let full = caps.get(0).map_or("", |m| m.as_str());
                        if full.contains(REDACTION_PREFIX) {
                            return full.to_string();
                        }
                        let scheme = caps.get(1).map_or("", |m| m.as_str());
                        let user = caps.get(2).map_or("", |m| m.as_str());
                        let pass = caps.get(3).map_or("", |m| m.as_str());
                        let combined = format!("{user}:{pass}");
                        format!("{scheme}{}@", self.marker("url_credentials", &combined))
                    })
                    .into_owned(),
                "query_param" => pattern
                    .regex
                    .replace_all(&output, |caps: &regex::Captures<'_>| {
                        let full = caps.get(0).map_or("", |m| m.as_str());
                        if full.contains(REDACTION_PREFIX) {
                            return full.to_string();
                        }
                        let prefix = caps.get(1).map_or("", |m| m.as_str());
                        let value = caps.get(2).map_or("", |m| m.as_str());
                        format!("{prefix}{}", self.marker("query_param", value))
                    })
                    .into_owned(),
                "assignment" => {
                    let source = output.as_str();
                    let replaced = pattern
                        .regex
                        .replace_all(source, |caps: &regex::Captures<'_>| {
                            let full = caps.get(0).map_or("", |m| m.as_str());
                            let start = caps.get(0).map_or(0, |m| m.start());
                            if full.contains(REDACTION_PREFIX)
                                || source[..start].ends_with(REDACTION_PREFIX)
                            {
                                return full.to_string();
                            }
                            let key = caps.get(1).map_or("", |m| m.as_str());
                            let sep = caps.get(2).map_or("", |m| m.as_str());
                            let (value, quote) = if let Some(m) = caps.get(3) {
                                (m.as_str(), "\"")
                            } else if let Some(m) = caps.get(4) {
                                (m.as_str(), "'")
                            } else {
                                (caps.get(5).map_or("", |m| m.as_str()), "")
                            };
                            if value.starts_with(REDACTION_PREFIX) {
                                return full.to_string();
                            }
                            format!(
                                "{key}{sep}{quote}{}{quote}",
                                self.marker("assignment", value)
                            )
                        })
                        .into_owned();
                    output = replaced;
                    continue;
                }
                label => pattern
                    .regex
                    .replace_all(&output, |caps: &regex::Captures<'_>| {
                        let full = caps.get(0).map_or("", |m| m.as_str());
                        if full.contains(REDACTION_PREFIX) {
                            full.to_string()
                        } else {
                            self.marker(label, full)
                        }
                    })
                    .into_owned(),
            };
        }
        output
    }

    /// Redact URLs (credentials and sensitive query values) and any inline tokens.
    pub fn redact_url(&self, url: &str) -> String {
        self.redact_text(url)
    }

    /// Recursively redact string values inside a JSON document.
    pub fn redact_json(&self, value: &mut Value) {
        match value {
            Value::String(text) => {
                *text = self.redact_text(text);
            }
            Value::Array(items) => {
                for item in items {
                    self.redact_json(item);
                }
            }
            Value::Object(map) => {
                for (_, item) in map.iter_mut() {
                    self.redact_json(item);
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }
}

/// Standalone fingerprint helper.
pub fn fingerprint(value: &str) -> String {
    let digest = Sha256::digest(value.as_bytes());
    let hex = hex::encode(digest);
    format!("sha256:{}", &hex[..16])
}

/// Standalone text redaction helper using the built-in pattern set.
pub fn redact_text(text: &str) -> String {
    Redactor::new().redact_text(text)
}

/// Line-oriented writer that redacts secrets before forwarding output.
///
/// It also suppresses multi-line private-key blocks even when a logger writes
/// them one line at a time.
#[derive(Debug)]
pub struct RedactingWriter<W: Write> {
    inner: W,
    buffer: Vec<u8>,
    in_private_key: bool,
}

impl<W: Write> RedactingWriter<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            buffer: Vec::new(),
            in_private_key: false,
        }
    }

    fn process_line(&mut self, line: &[u8]) -> io::Result<()> {
        let newline = line.ends_with(b"\n");
        let text = String::from_utf8_lossy(line);
        let redacted = if self.in_private_key {
            if text.contains("-----END ") && text.contains("PRIVATE KEY-----") {
                self.in_private_key = false;
            }
            format!("[REDACTED:private_key]{}", if newline { "\n" } else { "" })
        } else if text.contains("-----BEGIN ")
            && text.contains("PRIVATE KEY-----")
            && !text.contains("-----END ")
        {
            self.in_private_key = true;
            format!("[REDACTED:private_key]{}", if newline { "\n" } else { "" })
        } else {
            let redacted = Redactor::new().redact_text(&text);
            if redacted.contains("-----BEGIN ") && !redacted.contains("-----END ") {
                self.in_private_key = true;
            }
            redacted
        };
        self.inner.write_all(redacted.as_bytes())
    }

    fn drain_complete_lines(&mut self) -> io::Result<()> {
        while let Some(position) = self.buffer.iter().position(|byte| *byte == b'\n') {
            let line: Vec<u8> = self.buffer.drain(..=position).collect();
            self.process_line(&line)?;
        }
        Ok(())
    }

    /// Flush pending buffered text through redaction and into the inner writer.
    pub fn finish(&mut self) -> io::Result<()> {
        self.drain_complete_lines()?;
        if !self.buffer.is_empty() {
            let line = std::mem::take(&mut self.buffer);
            self.process_line(&line)?;
        }
        self.inner.flush()
    }
}

impl<W: Write> Write for RedactingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        const MAX_PARTIAL_BUFFER: usize = 256 * 1024;
        self.buffer.extend_from_slice(buf);
        self.drain_complete_lines()?;
        if self.buffer.len() > MAX_PARTIAL_BUFFER {
            let pending = std::mem::take(&mut self.buffer);
            let text = String::from_utf8_lossy(&pending);
            let redacted = Redactor::new().redact_text(&text);
            self.inner.write_all(redacted.as_bytes())?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.finish()
    }
}

/// `tracing_subscriber` writer that redacts secrets on stderr.
#[derive(Debug, Clone, Copy, Default)]
pub struct RedactingMakeWriter;

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for RedactingMakeWriter {
    type Writer = RedactingWriter<io::Stderr>;

    fn make_writer(&'a self) -> Self::Writer {
        RedactingWriter::new(io::stderr())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // All credential-like strings below are synthetic test values.
    const FAKE_AWS_KEY: &str = "AKIAIOSFODNN7EXAMPLE";
    const FAKE_GH_TOKEN: &str = "ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD";
    const FAKE_GL_TOKEN: &str = "glpat-abcdefghijklmnopqrstuvwxyz123456";
    const FAKE_STRIPE_KEY: &str = "sk_test_1234567890abcdefghijklmnop";
    const FAKE_JWT: &str =
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnopqrstuv";

    #[test]
    fn fingerprint_is_stable_and_does_not_contain_secret() {
        let redactor = Redactor::new();
        let fp1 = redactor.fingerprint(FAKE_GH_TOKEN);
        let fp2 = redactor.fingerprint(FAKE_GH_TOKEN);
        assert_eq!(fp1, fp2);
        assert!(fp1.starts_with("sha256:"));
        assert_eq!(fp1.len(), "sha256:".len() + 16);
        assert!(!fp1.contains(FAKE_GH_TOKEN));
        assert_ne!(fp1, redactor.fingerprint("different"));
    }

    #[test]
    fn redacts_common_credential_patterns() {
        let redactor = Redactor::new();
        let input = format!(
            "aws={FAKE_AWS_KEY} gh={FAKE_GH_TOKEN} gl={FAKE_GL_TOKEN} stripe={FAKE_STRIPE_KEY} jwt={FAKE_JWT}"
        );
        let output = redactor.redact_text(&input);
        for secret in [
            FAKE_AWS_KEY,
            FAKE_GH_TOKEN,
            FAKE_GL_TOKEN,
            FAKE_STRIPE_KEY,
            FAKE_JWT,
        ] {
            assert!(!output.contains(secret), "secret leaked: {output}");
        }
        assert!(output.contains("[REDACTED:aws_access_key:sha256:"));
        assert!(output.contains("[REDACTED:github_token:sha256:"));
        assert!(output.contains("[REDACTED:gitlab_token:sha256:"));
        assert!(output.contains("[REDACTED:stripe_key:sha256:"));
        assert!(output.contains("[REDACTED:jwt:sha256:"));
    }

    #[test]
    fn redacts_assignments_and_is_idempotent() {
        let redactor = Redactor::new();
        let input = "password = \"hunter2-secret\"\napi_key: abcdef123456\n";
        let output = redactor.redact_text(input);
        assert!(!output.contains("hunter2-secret"));
        assert!(!output.contains("abcdef123456"));
        assert!(output.contains("password = \"[REDACTED:assignment:sha256:"));
        assert_eq!(redactor.redact_text(&output), output);
    }

    #[test]
    fn redacts_private_key_blocks() {
        let redactor = Redactor::new();
        let block = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA1234567890\nabcdefghijklmnop\n-----END RSA PRIVATE KEY-----";
        let output = redactor.redact_text(block);
        assert!(!output.contains("MIIEowIBAAKCAQEA"));
        assert!(output.starts_with("[REDACTED:private_key:sha256:"));
        assert!(output.ends_with(']'));
    }

    #[test]
    fn redacts_urls_and_query_parameters() {
        let redactor = Redactor::new();
        let url = "https://alice:supersecret@example.test/path?token=abc123&safe=yes";
        let output = redactor.redact_text(url);
        assert!(!output.contains("alice"));
        assert!(!output.contains("supersecret"));
        assert!(!output.contains("abc123"));
        assert!(output.contains("https://[REDACTED:url_credentials:"));
        assert!(output.contains("?token=[REDACTED:query_param:"));
        assert!(output.contains("&safe=yes"));
    }

    #[test]
    fn redacts_bearer_tokens() {
        let redactor = Redactor::new();
        let output = redactor.redact_text("Authorization: Bearer abcdefghijklmnopqrstuvwxyz");
        assert!(!output.contains("abcdefghijklmnopqrstuvwxyz"));
        assert!(output.contains("Authorization: [REDACTED:bearer_token:"));
    }

    #[test]
    fn leaves_benign_text_unchanged() {
        let redactor = Redactor::new();
        let input = "Scan completed: 3 findings, no high severity issues. file.rs:42";
        assert_eq!(redactor.redact_text(input), input);
    }

    #[test]
    fn redact_json_recursively() {
        let redactor = Redactor::new();
        let mut value = serde_json::json!({
            "evidence": format!("token={FAKE_AWS_KEY}"),
            "nested": [{"text": format!("Authorization: Bearer {FAKE_GH_TOKEN}")}],
            "count": 2
        });
        redactor.redact_json(&mut value);
        let text = value.to_string();
        assert!(!text.contains(FAKE_AWS_KEY));
        assert!(!text.contains(FAKE_GH_TOKEN));
        assert_eq!(value["count"], 2);
    }

    #[test]
    fn redacting_writer_hides_line_secrets() {
        let mut output = Vec::new();
        {
            let mut writer = RedactingWriter::new(&mut output);
            write!(writer, "line one {FAKE_AWS_KEY}\nline two\n").unwrap();
            writer.finish().unwrap();
        }
        let text = String::from_utf8(output).unwrap();
        assert!(!text.contains(FAKE_AWS_KEY));
        assert!(text.contains("[REDACTED:aws_access_key:"));
        assert!(text.contains("line two\n"));
    }

    #[test]
    fn redacting_writer_suppresses_multiline_private_key() {
        let mut output = Vec::new();
        {
            let mut writer = RedactingWriter::new(&mut output);
            write!(
                writer,
                "before\n-----BEGIN EC PRIVATE KEY-----\nSECRETKEYBODYLINE\nMOREKEYDATA\n-----END EC PRIVATE KEY-----\nafter\n"
            )
            .unwrap();
            writer.finish().unwrap();
        }
        let text = String::from_utf8(output).unwrap();
        assert!(!text.contains("SECRETKEYBODYLINE"));
        assert!(!text.contains("MOREKEYDATA"));
        assert!(text.contains("before\n"));
        assert!(text.contains("after\n"));
        assert!(text.contains("[REDACTED:private_key]"));
    }

    #[test]
    fn redacting_writer_bounds_partial_buffer() {
        let mut output = Vec::new();
        {
            let mut writer = RedactingWriter::new(&mut output);
            let chunk = "a".repeat(300 * 1024);
            writer.write_all(chunk.as_bytes()).unwrap();
            writer.finish().unwrap();
        }
        // Content larger than the partial buffer is written through redaction.
        assert!(output.len() >= 256 * 1024);
    }
}
