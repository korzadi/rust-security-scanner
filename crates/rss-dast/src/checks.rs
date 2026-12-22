//! Passive check rules and response evaluation.
//!
//! All rules are deterministic observations of already-fetched responses and
//! TLS handshakes. Nothing in this module performs I/O, sends requests, or
//! modifies target state. Evidence never contains response bodies or cookie
//! values — only cookie names, attribute flags and structural metadata.

use rss_core::model::{
    Confidence, Evidence, Finding, FindingCategory, Location, RuleCatalog, RuleMetadata, Severity,
};

/// Stable engine name used in findings, diagnostics and rule metadata.
pub const ENGINE_NAME: &str = "dast";

/// Rule version assigned to every rule in this release.
pub const RULE_VERSION: &str = "1.0.0";

/// Certificate-expiry warning window in seconds (30 days).
pub const EXPIRY_WARNING_WINDOW_SECS: i64 = 30 * 24 * 60 * 60;

/// Stable rule identifier constants.
pub mod ids {
    pub const CLEARTEXT_TRANSPORT: &str = "RSS-DAST-001";
    pub const HTTPS_TO_HTTP_REDIRECT: &str = "RSS-DAST-002";
    pub const HSTS_MISSING: &str = "RSS-DAST-003";
    pub const CSP_MISSING: &str = "RSS-DAST-004";
    pub const X_CONTENT_TYPE_OPTIONS_MISSING: &str = "RSS-DAST-005";
    pub const REFERRER_POLICY_MISSING: &str = "RSS-DAST-006";
    pub const COOKIE_MISSING_SECURE: &str = "RSS-DAST-007";
    pub const COOKIE_MISSING_HTTPONLY: &str = "RSS-DAST-008";
    pub const COOKIE_SAMESITE_NONE_INSECURE: &str = "RSS-DAST-009";
    pub const COOKIE_OVER_CLEARTEXT: &str = "RSS-DAST-010";
    pub const SERVER_VERSION_DISCLOSURE: &str = "RSS-DAST-011";
    pub const X_POWERED_BY_DISCLOSURE: &str = "RSS-DAST-012";
    pub const TLS_CERTIFICATE_EXPIRED: &str = "RSS-DAST-013";
    pub const TLS_CERTIFICATE_EXPIRING_SOON: &str = "RSS-DAST-014";
}

/// Full rule catalogue with references and remediation guidance.
pub fn rule_catalog() -> Vec<RuleMetadata> {
    use ids::*;
    let rules = vec![
        metadata(
            CLEARTEXT_TRANSPORT,
            "Target served over cleartext HTTP",
            Severity::Medium,
            Confidence::High,
            "The authorized target was reached over unencrypted HTTP, so request and \
             response contents are readable and modifiable by network intermediaries.",
            "Serve the site over HTTPS and redirect cleartext requests to the HTTPS \
             endpoint with HSTS enabled.",
            vec!["https://owasp.org/www-project-web-security-testing-guide/"],
            &["transport", "http"],
        ),
        metadata(
            HTTPS_TO_HTTP_REDIRECT,
            "HTTPS target redirects to cleartext HTTP",
            Severity::High,
            Confidence::High,
            "A redirect hop moved from HTTPS to HTTP, exposing all subsequent \
             requests and any cookies set after the downgrade to network observers.",
            "Remove the downgrade redirect; redirect only between HTTPS URLs and \
             enable HSTS to prevent downgrade interception.",
            vec!["https://datatracker.ietf.org/doc/html/rfc6797"],
            &["transport", "redirect"],
        ),
        metadata(
            HSTS_MISSING,
            "HTTPS response without Strict-Transport-Security",
            Severity::Low,
            Confidence::High,
            "The HTTPS response did not include a Strict-Transport-Security header, \
             so clients may still be redirected to or tricked into using HTTP.",
            "Send a Strict-Transport-Security header with an appropriate max-age and \
             consider the includeSubDomains and preload directives.",
            vec!["https://datatracker.ietf.org/doc/html/rfc6797"],
            &["transport", "hsts"],
        ),
        metadata(
            CSP_MISSING,
            "HTML response without Content-Security-Policy",
            Severity::Medium,
            Confidence::High,
            "The HTML response did not include a Content-Security-Policy header, \
             increasing exposure to cross-site scripting and content-injection \
             attacks.",
            "Define a Content-Security-Policy that restricts script, style, frame \
             and connection sources to what the application needs.",
            vec!["https://developer.mozilla.org/docs/Web/HTTP/CSP"],
            &["headers", "csp"],
        ),
        metadata(
            X_CONTENT_TYPE_OPTIONS_MISSING,
            "Response without X-Content-Type-Options",
            Severity::Low,
            Confidence::High,
            "The response did not include X-Content-Type-Options: nosniff, allowing \
             browsers to MIME-sniff response bodies instead of honoring the \
             declared content type.",
            "Send X-Content-Type-Options: nosniff on all responses and ensure the \
             declared Content-Type is correct.",
            vec!["https://developer.mozilla.org/docs/Web/HTTP/Headers/X-Content-Type-Options"],
            &["headers"],
        ),
        metadata(
            REFERRER_POLICY_MISSING,
            "Response without Referrer-Policy",
            Severity::Informational,
            Confidence::High,
            "The response did not declare a Referrer-Policy, so full URLs may leak \
             to third-party sites through the Referer header.",
            "Send a Referrer-Policy header, for example strict-origin-when-cross-origin.",
            vec!["https://developer.mozilla.org/docs/Web/HTTP/Headers/Referrer-Policy"],
            &["headers", "privacy"],
        ),
        metadata(
            COOKIE_MISSING_SECURE,
            "Cookie set over HTTPS without the Secure attribute",
            Severity::Medium,
            Confidence::High,
            "A cookie was set on an HTTPS response without the Secure attribute, so \
             the browser will also transmit it over cleartext HTTP connections.",
            "Add the Secure attribute to every cookie and set HSTS.",
            vec!["https://datatracker.ietf.org/doc/html/rfc6265bis"],
            &["cookies"],
        ),
        metadata(
            COOKIE_MISSING_HTTPONLY,
            "Cookie set without the HttpOnly attribute",
            Severity::Low,
            Confidence::High,
            "A cookie was set without the HttpOnly attribute, so scripts running in \
             the page context can read it, increasing the impact of cross-site \
             scripting.",
            "Add the HttpOnly attribute to cookies that scripts do not need to read.",
            vec!["https://datatracker.ietf.org/doc/html/rfc6265bis"],
            &["cookies"],
        ),
        metadata(
            COOKIE_SAMESITE_NONE_INSECURE,
            "Cookie uses SameSite=None without Secure",
            Severity::High,
            Confidence::High,
            "A cookie was set with SameSite=None but without the Secure attribute; \
             browsers reject this combination, and where it is accepted the cookie \
             is sent on every cross-site request unconditionally.",
            "Either use SameSite=Lax or Strict, or set SameSite=None together with \
             the Secure attribute over HTTPS.",
            vec!["https://datatracker.ietf.org/doc/html/rfc6265bis"],
            &["cookies", "samesite"],
        ),
        metadata(
            COOKIE_OVER_CLEARTEXT,
            "Cookie set over cleartext HTTP",
            Severity::Medium,
            Confidence::High,
            "A cookie was set on a cleartext HTTP response, exposing its value to \
             any network observer.",
            "Set cookies only on HTTPS responses with the Secure attribute.",
            vec!["https://datatracker.ietf.org/doc/html/rfc6265bis"],
            &["cookies", "transport"],
        ),
        metadata(
            SERVER_VERSION_DISCLOSURE,
            "Server header discloses a version",
            Severity::Informational,
            Confidence::Low,
            "The Server header appears to contain a version number, which helps \
             attackers match known software vulnerabilities.",
            "Remove or generalize version information in the Server header.",
            vec!["https://owasp.org/www-project-web-security-testing-guide/"],
            &["headers", "fingerprinting"],
        ),
        metadata(
            X_POWERED_BY_DISCLOSURE,
            "X-Powered-By header discloses technology",
            Severity::Informational,
            Confidence::High,
            "The response includes X-Powered-By, disclosing server-side technology \
             details useful for targeted attacks.",
            "Remove the X-Powered-By header.",
            vec!["https://owasp.org/www-project-web-security-testing-guide/"],
            &["headers", "fingerprinting"],
        ),
        metadata(
            TLS_CERTIFICATE_EXPIRED,
            "TLS certificate has expired",
            Severity::High,
            Confidence::High,
            "The leaf certificate presented by the target is no longer valid; users \
             see TLS warnings and cannot establish trusted connections.",
            "Replace the expired certificate with a currently valid one.",
            vec!["https://owasp.org/www-project-web-security-testing-guide/"],
            &["tls", "certificate"],
        ),
        metadata(
            TLS_CERTIFICATE_EXPIRING_SOON,
            "TLS certificate expires within 30 days",
            Severity::Low,
            Confidence::High,
            "The leaf certificate presented by the target will expire soon; plan a \
             renewal to avoid an outage and browser warnings.",
            "Renew the certificate before expiry and automate renewals.",
            vec!["https://owasp.org/www-project-web-security-testing-guide/"],
            &["tls", "certificate"],
        ),
    ];
    rules
}

/// Validated rule catalogue.
pub fn catalog() -> RuleCatalog {
    RuleCatalog::new(rule_catalog())
}

#[allow(clippy::too_many_arguments)]
fn metadata(
    id: &str,
    title: &str,
    severity: Severity,
    confidence: Confidence,
    description: &str,
    remediation: &str,
    references: Vec<&str>,
    tags: &[&str],
) -> RuleMetadata {
    let mut rule = RuleMetadata::new(
        id,
        title,
        FindingCategory::Dast,
        severity,
        confidence,
        description,
        remediation,
    )
    .with_engine(ENGINE_NAME)
    .with_rule_version(RULE_VERSION);
    for reference in references {
        rule = rule.with_reference(reference);
    }
    for tag in tags {
        rule = rule.with_tag((*tag).to_string());
    }
    rule
}

/// One observed request/response pair in a validated redirect chain.
#[derive(Debug, Clone)]
pub struct ObservedHop {
    pub request_scheme: String,
    pub response: crate::client::FetchedResponse,
}

impl ObservedHop {
    fn is_https(&self) -> bool {
        self.request_scheme == "https"
    }
}

/// Analyze observed hops (in order) and optional TLS observations for the
/// initial and final HTTPS endpoints. `now_unix` anchors expiry checks.
pub fn evaluate(
    hops: &[ObservedHop],
    tls_observations: &[(String, crate::client::TlsInfo)],
    now_unix: i64,
) -> Vec<Finding> {
    let catalog = catalog();
    let mut findings = Vec::new();

    for (index, hop) in hops.iter().enumerate() {
        let response = &hop.response;

        if index == 0 && !hop.is_https() {
            findings.push(build(
                &catalog,
                ids::CLEARTEXT_TRANSPORT,
                Location::url(&response.url),
                Evidence::new("target responded over unencrypted HTTP"),
                None,
            ));
        }

        if index > 0 && !hop.is_https() && hops[index - 1].is_https() {
            findings.push(build(
                &catalog,
                ids::HTTPS_TO_HTTP_REDIRECT,
                Location::url(&response.url),
                Evidence::new("redirect chain downgraded from HTTPS to HTTP"),
                None,
            ));
        }

        if hop.is_https() && response.header("strict-transport-security").is_none() {
            findings.push(build(
                &catalog,
                ids::HSTS_MISSING,
                Location::url(&response.url),
                Evidence::new("HTTPS response did not include Strict-Transport-Security"),
                None,
            ));
        }

        let is_html = response
            .content_type
            .as_deref()
            .map(|value| value.to_ascii_lowercase().starts_with("text/html"))
            .unwrap_or(false);
        if is_html && response.header("content-security-policy").is_none() {
            findings.push(build(
                &catalog,
                ids::CSP_MISSING,
                Location::url(&response.url),
                Evidence::new("HTML response did not include Content-Security-Policy"),
                None,
            ));
        }

        if response.header("x-content-type-options").is_none() {
            findings.push(build(
                &catalog,
                ids::X_CONTENT_TYPE_OPTIONS_MISSING,
                Location::url(&response.url),
                Evidence::new("response did not include X-Content-Type-Options"),
                None,
            ));
        }

        if response.header("referrer-policy").is_none() {
            findings.push(build(
                &catalog,
                ids::REFERRER_POLICY_MISSING,
                Location::url(&response.url),
                Evidence::new("response did not declare a Referrer-Policy"),
                None,
            ));
        }

        if let Some(server) = response.header("server") {
            if server.chars().any(|c| c.is_ascii_digit()) {
                findings.push(build(
                    &catalog,
                    ids::SERVER_VERSION_DISCLOSURE,
                    Location::url(&response.url),
                    Evidence::new("Server header appears to disclose a version number"),
                    None,
                ));
            }
        }

        if response.header("x-powered-by").is_some() {
            findings.push(build(
                &catalog,
                ids::X_POWERED_BY_DISCLOSURE,
                Location::url(&response.url),
                Evidence::new("response includes X-Powered-By technology disclosure"),
                None,
            ));
        }

        for cookie_header in &response.set_cookie {
            let Some(cookie) = parse_cookie(cookie_header) else {
                continue;
            };
            if cookie.name.is_empty() {
                continue;
            }
            let discriminator = Some(cookie.name.as_str());

            if hop.is_https() && !cookie.has_secure {
                findings.push(build(
                    &catalog,
                    ids::COOKIE_MISSING_SECURE,
                    Location::url(&response.url),
                    Evidence::new(format!(
                        "cookie '{}' set over HTTPS without the Secure attribute",
                        cookie.name
                    )),
                    discriminator,
                ));
            }
            if !cookie.has_httponly {
                findings.push(build(
                    &catalog,
                    ids::COOKIE_MISSING_HTTPONLY,
                    Location::url(&response.url),
                    Evidence::new(format!(
                        "cookie '{}' set without the HttpOnly attribute",
                        cookie.name
                    )),
                    discriminator,
                ));
            }
            if cookie.samesite_none && !cookie.has_secure {
                findings.push(build(
                    &catalog,
                    ids::COOKIE_SAMESITE_NONE_INSECURE,
                    Location::url(&response.url),
                    Evidence::new(format!(
                        "cookie '{}' uses SameSite=None without Secure",
                        cookie.name
                    )),
                    discriminator,
                ));
            }
            if !hop.is_https() {
                findings.push(build(
                    &catalog,
                    ids::COOKIE_OVER_CLEARTEXT,
                    Location::url(&response.url),
                    Evidence::new(format!(
                        "cookie '{}' was set over cleartext HTTP",
                        cookie.name
                    )),
                    discriminator,
                ));
            }
        }
    }

    for (url, info) in tls_observations {
        let Some(not_after) = info.not_after else {
            continue;
        };
        if not_after <= now_unix {
            findings.push(build(
                &catalog,
                ids::TLS_CERTIFICATE_EXPIRED,
                Location::url(url),
                Evidence::new("leaf certificate validity window has ended"),
                None,
            ));
        } else if not_after - now_unix <= EXPIRY_WARNING_WINDOW_SECS {
            findings.push(build(
                &catalog,
                ids::TLS_CERTIFICATE_EXPIRING_SOON,
                Location::url(url),
                Evidence::new("leaf certificate expires within 30 days"),
                None,
            ));
        }
    }

    findings
}

fn build(
    catalog: &RuleCatalog,
    rule_id: &str,
    location: Location,
    evidence: rss_core::model::Evidence,
    discriminator: Option<&str>,
) -> Finding {
    let Some(rule) = catalog.find(rule_id) else {
        // The catalog is static and validated by tests; this cannot happen.
        unreachable!("dast rule '{rule_id}' missing from static catalog");
    };
    Finding::from_rule(rule, location, evidence, discriminator)
}

/// Parsed cookie metadata. Cookie values are deliberately discarded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CookieObservation {
    pub name: String,
    pub has_secure: bool,
    pub has_httponly: bool,
    pub samesite_none: bool,
}

/// Maximum characters retained from a cookie name.
pub const MAX_COOKIE_NAME_CHARS: usize = 64;

fn parse_cookie(header: &str) -> Option<CookieObservation> {
    let mut parts = header.split(';');
    let pair = parts.next()?;
    let mut name_value = pair.splitn(2, '=');
    let raw_name = name_value.next()?.trim();
    if raw_name.is_empty() || raw_name.chars().any(char::is_control) {
        return None;
    }
    let name = crate::client::truncate_public(&sanitize(raw_name), MAX_COOKIE_NAME_CHARS);

    let mut has_secure = false;
    let mut has_httponly = false;
    let mut samesite_none = false;
    for attribute in parts {
        let attribute = attribute.trim();
        let lower = attribute.to_ascii_lowercase();
        if lower == "secure" {
            has_secure = true;
        } else if lower == "httponly" {
            has_httponly = true;
        } else if let Some(mode) = lower.strip_prefix("samesite=") {
            samesite_none = mode.trim() == "none";
        }
    }
    Some(CookieObservation {
        name,
        has_secure,
        has_httponly,
        samesite_none,
    })
}

fn sanitize(value: &str) -> String {
    value
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::FetchedResponse;

    fn hop(scheme: &str, url: &str, headers: Vec<(&str, &str)>, cookies: Vec<&str>) -> ObservedHop {
        ObservedHop {
            request_scheme: scheme.to_string(),
            response: FetchedResponse {
                url: url.to_string(),
                status: 200,
                headers: headers
                    .into_iter()
                    .map(|(name, value)| (name.to_string(), value.to_string()))
                    .collect(),
                set_cookie: cookies.into_iter().map(str::to_string).collect(),
                content_type: None,
                body_bytes_read: 0,
                body_truncated: false,
            },
        }
    }

    fn rule_ids(findings: &[Finding]) -> Vec<&str> {
        findings.iter().map(|f| f.rule_id.as_str()).collect()
    }

    #[test]
    fn catalog_is_valid_unique_and_complete() {
        let catalog = catalog();
        catalog.validate().unwrap();
        assert_eq!(catalog.rules.len(), 14);
        for rule in &catalog.rules {
            assert_eq!(rule.category, FindingCategory::Dast);
            assert_eq!(rule.engine, "dast");
            assert!(!rule.remediation.is_empty());
        }
    }

    #[test]
    fn cleartext_target_reports_transport_finding_once() {
        let hops = vec![hop("http", "http://example.test/", Vec::new(), Vec::new())];
        let findings = evaluate(&hops, &[], 0);
        let matches = findings
            .iter()
            .filter(|f| f.rule_id == ids::CLEARTEXT_TRANSPORT)
            .count();
        assert_eq!(matches, 1);
        assert_eq!(findings[0].severity, Severity::Medium);
    }

    #[test]
    fn https_target_without_findings_is_clean() {
        let hops = vec![hop(
            "https",
            "https://example.test/",
            vec![
                ("Strict-Transport-Security", "max-age=63072000"),
                ("Content-Security-Policy", "default-src 'self'"),
                ("X-Content-Type-Options", "nosniff"),
                ("Referrer-Policy", "strict-origin-when-cross-origin"),
            ],
            Vec::new(),
        )];
        let findings = evaluate(&hops, &[], 0);
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");
    }

    #[test]
    fn header_rules_fire_per_rule() {
        let hops = vec![hop(
            "https",
            "https://example.test/",
            Vec::new(),
            Vec::new(),
        )];
        let findings = evaluate(&hops, &[], 0);
        let ids = rule_ids(&findings);
        assert!(ids.contains(&ids::HSTS_MISSING));
        assert!(!ids.contains(&ids::CLEARTEXT_TRANSPORT));
        assert!(!ids.contains(&ids::CSP_MISSING), "CSP only applies to HTML");
        assert!(ids.contains(&ids::X_CONTENT_TYPE_OPTIONS_MISSING));
        assert!(ids.contains(&ids::REFERRER_POLICY_MISSING));
    }

    #[test]
    fn csp_check_is_scoped_to_html() {
        let mut with_html = hop("https", "https://example.test/", Vec::new(), Vec::new());
        with_html.response.content_type = Some("text/html; charset=utf-8".into());
        assert!(rule_ids(&evaluate(&[with_html.clone()], &[], 0)).contains(&ids::CSP_MISSING));

        with_html.response.content_type = Some("application/json".into());
        assert!(!rule_ids(&evaluate(&[with_html], &[], 0)).contains(&ids::CSP_MISSING));
    }

    #[test]
    fn redirect_downgrade_is_detected() {
        let hops = vec![
            hop("https", "https://example.test/a", Vec::new(), Vec::new()),
            hop("http", "http://example.test/b", Vec::new(), Vec::new()),
        ];
        let findings = evaluate(&hops, &[], 0);
        assert!(rule_ids(&findings).contains(&ids::HTTPS_TO_HTTP_REDIRECT));
    }

    #[test]
    fn same_site_redirects_do_not_report_downgrade() {
        let hops = vec![
            hop("https", "https://example.test/a", Vec::new(), Vec::new()),
            hop("https", "https://example.test/b", Vec::new(), Vec::new()),
        ];
        let findings = evaluate(&hops, &[], 0);
        assert!(!rule_ids(&findings).contains(&ids::HTTPS_TO_HTTP_REDIRECT));
    }

    #[test]
    fn cookie_rules_report_names_but_never_values() {
        let hops = vec![hop(
            "https",
            "https://example.test/",
            Vec::new(),
            vec!["sessionid=TOPSECRETVALUE123; Path=/; SameSite=None"],
        )];
        let findings = evaluate(&hops, &[], 0);
        let ids = rule_ids(&findings);
        assert!(ids.contains(&ids::COOKIE_MISSING_SECURE));
        assert!(ids.contains(&ids::COOKIE_MISSING_HTTPONLY));
        assert!(ids.contains(&ids::COOKIE_SAMESITE_NONE_INSECURE));
        let serialized = serde_json::to_string(&findings).unwrap();
        assert!(!serialized.contains("TOPSECRETVALUE123"));
        assert!(serialized.contains("sessionid"));
    }

    #[test]
    fn secure_httponly_cookie_over_https_is_clean() {
        let hops = vec![hop(
            "https",
            "https://example.test/",
            vec![
                ("Strict-Transport-Security", "max-age=63072000"),
                ("X-Content-Type-Options", "nosniff"),
                ("Referrer-Policy", "strict-origin-when-cross-origin"),
            ],
            vec!["sessionid=redacted-value; Secure; HttpOnly; SameSite=Strict"],
        )];
        let findings = evaluate(&hops, &[], 0);
        assert!(
            findings.is_empty(),
            "fully-flagged cookie must be clean: {findings:?}"
        );
    }

    #[test]
    fn cookie_over_cleartext_is_reported() {
        let hops = vec![hop(
            "http",
            "http://example.test/",
            Vec::new(),
            vec!["sid=whatever; Secure; HttpOnly"],
        )];
        let findings = evaluate(&hops, &[], 0);
        assert!(rule_ids(&findings).contains(&ids::COOKIE_OVER_CLEARTEXT));
        assert!(!rule_ids(&findings).contains(&ids::COOKIE_MISSING_SECURE));
    }

    #[test]
    fn cookie_attribute_parsing_is_case_insensitive() {
        let cookie = parse_cookie("SID=value; SECURE; HTTPONLY; SAMESITE=NONE").unwrap();
        assert!(cookie.has_secure && cookie.has_httponly && cookie.samesite_none);
        assert_eq!(cookie.name, "SID");
        let none = parse_cookie("SID=value; SameSite=Lax").unwrap();
        assert!(!none.samesite_none);
    }

    #[test]
    fn cookie_names_are_sanitized_and_bounded() {
        let cookie = parse_cookie(&format!("{}=v", "n".repeat(200))).unwrap();
        assert_eq!(cookie.name.chars().count(), MAX_COOKIE_NAME_CHARS);
        assert!(parse_cookie("=value").is_none());
        assert!(parse_cookie("na\tme=value; Secure").is_none());
    }

    #[test]
    fn disclosure_rules_use_evidence_and_confidence() {
        let hops = vec![hop(
            "https",
            "https://example.test/",
            vec![("Server", "nginx/1.24.0"), ("X-Powered-By", "PHP/8.2")],
            Vec::new(),
        )];
        let findings = evaluate(&hops, &[], 0);
        let ids = rule_ids(&findings);
        assert!(ids.contains(&ids::SERVER_VERSION_DISCLOSURE));
        assert!(ids.contains(&ids::X_POWERED_BY_DISCLOSURE));
        let server = findings
            .iter()
            .find(|f| f.rule_id == ids::SERVER_VERSION_DISCLOSURE)
            .unwrap();
        assert_eq!(server.confidence, Confidence::Low);
    }

    #[test]
    fn plain_server_header_without_version_is_ignored() {
        let hops = vec![hop(
            "https",
            "https://example.test/",
            vec![("Server", "nginx")],
            Vec::new(),
        )];
        let findings = evaluate(&hops, &[], 0);
        assert!(!rule_ids(&findings).contains(&ids::SERVER_VERSION_DISCLOSURE));
    }

    #[test]
    fn tls_expiry_rules_fire_on_validity_window() {
        let info = |not_after: i64| crate::client::TlsInfo {
            negotiated_version: Some("TLSv1_3".into()),
            not_before: Some(not_after - 365 * 24 * 3600),
            not_after: Some(not_after),
            subject_common_name: Some("example.test".into()),
        };
        let expiry = 100_000_000i64; // roughly three years after the epoch
        let observations = vec![("https://example.test/".to_string(), info(expiry))];

        let expired = evaluate(&[], &observations, expiry + 24 * 3600);
        assert!(rule_ids(&expired).contains(&ids::TLS_CERTIFICATE_EXPIRED));

        let soon = evaluate(&[], &observations, expiry - 24 * 3600);
        assert!(rule_ids(&soon).contains(&ids::TLS_CERTIFICATE_EXPIRING_SOON));

        let fine = evaluate(&[], &observations, 0);
        assert!(rule_ids(&fine).is_empty());
    }

    #[test]
    fn evidence_never_contains_response_headers_or_cookie_values() {
        let secret = "BearerAbsolutelySecretTokenValue";
        let hops = vec![hop(
            "https",
            "https://example.test/",
            vec![("Authorization", secret)],
            vec!["sid=secret-cookie-value; SameSite=None"],
        )];
        let findings = evaluate(&hops, &[], 0);
        let serialized = serde_json::to_string(&findings).unwrap();
        assert!(!serialized.contains(secret));
        assert!(!serialized.contains("secret-cookie-value"));
    }
}
