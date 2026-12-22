//! Passive web/API assessment engine.
//!
//! The engine performs bounded, non-destructive GET requests against an
//! explicitly authorized URL target. Every hop — including redirect
//! destinations — is re-resolved and re-validated against the network safety
//! policy, and each connection is pinned to a policy-approved address so DNS
//! rebinding between check and use is ineffective. Requests are never
//! auto-followed, bodies are never stored, and nothing but GET is ever sent.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use rss_core::context::{ScanContext, ScanTarget};
use rss_core::engine::{Engine, EngineOutput, ScanInput};
use rss_core::error::{Result, RssError};
use rss_core::model::{Diagnostic, DiagnosticLevel, RuleMetadata};
use url::Url;

use crate::checks::{self, ObservedHop};
use crate::client::{BoundedHttpClient, FetchLimits, HttpClient};
use crate::policy::{NetworkPolicy, Prohibited};
use crate::resolver::{SystemResolver, TargetResolver};

/// Engine limitations included in every scan report when this engine runs.
pub const DAST_LIMITATIONS: &str = "DAST checks are passive, single-GET observations of explicitly authorized targets; they cannot prove an application is secure.\n\
Only one URL target is assessed per scan, with at most the configured redirect hops; only GET requests are sent and no form submission, fuzzing, brute force or state-changing interaction is performed.\n\
Response bodies are never stored; header and cookie analysis is bounded by configured response-size, header-count and value-length caps.\n\
TLS observations read certificate validity and negotiated protocol version through an inspection handshake with verification disabled; trust decisions are made only by the fully verifying HTTP client.\n\
TLS versions below 1.2 cannot be tested with the bundled TLS stack; a failed inspection handshake is reported as a diagnostic, not as proof of weak TLS.\n\
Cookie findings reflect the flags observed on the responses seen during the scan and do not evaluate application logic, session lifecycle or authentication flows.";

/// Maximum hops including the initial request (bounded by config anyway).
pub const MAX_HOPS_HARD_CAP: usize = 12;

/// Bounded passive web/API assessment engine.
pub struct DastEngine {
    client: Arc<dyn HttpClient>,
    resolver: Arc<dyn TargetResolver>,
}

impl DastEngine {
    pub fn new() -> Self {
        Self {
            client: Arc::new(BoundedHttpClient::new(FetchLimits::from_config(
                &rss_core::config::DastConfig::default(),
            ))),
            resolver: Arc::new(SystemResolver),
        }
    }

    /// Construct with explicit client and resolver (used by the CLI and tests).
    pub fn with_parts(client: Arc<dyn HttpClient>, resolver: Arc<dyn TargetResolver>) -> Self {
        Self { client, resolver }
    }
}

impl Default for DastEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Engine for DastEngine {
    fn name(&self) -> &'static str {
        checks::ENGINE_NAME
    }

    fn description(&self) -> &'static str {
        "Bounded passive web/API checks (transport, TLS validity, security headers, cookies, redirects) against explicitly authorized targets."
    }

    fn rules(&self) -> Vec<RuleMetadata> {
        checks::rule_catalog()
    }

    fn applies_to(&self, target: &ScanTarget) -> bool {
        target.is_url()
    }

    async fn analyze(&self, ctx: &ScanContext, _input: &ScanInput) -> Result<EngineOutput> {
        ctx.checkpoint()?;
        // Defense in depth: the orchestrator and ScanContext already enforce
        // the authorization acknowledgement before any engine runs.
        if !ctx.authorized {
            return Err(RssError::Forbidden(
                "web/API scanning requires explicit authorization acknowledgement".into(),
            ));
        }

        let ScanTarget::Url { url } = &ctx.target else {
            return Err(RssError::InvalidInput(
                "dast engine only supports URL targets".into(),
            ));
        };
        let config = &ctx.config.dast;
        let policy = NetworkPolicy::from_config(config);
        let mut current = Url::parse(url)
            .map_err(|_| RssError::InvalidInput("target must be a valid URL".into()))?;
        policy
            .validate_url(&current)
            .map_err(|prohibited| policy_error(&prohibited))?;

        let mut hops: Vec<ObservedHop> = Vec::new();
        let mut diagnostics: Vec<Diagnostic> = Vec::new();
        let mut requests_issued: usize = 0;
        let mut truncated_responses: usize = 0;
        let mut target_reachable = false;
        let max_hops = (config.max_redirects + 1).min(MAX_HOPS_HARD_CAP);

        for hop_index in 0..max_hops {
            ctx.checkpoint()?;
            let Some(host) = current.host_str().map(str::to_string) else {
                diagnostics.push(
                    Diagnostic::error("dast.invalid_target", "target has no hostname")
                        .with_engine(checks::ENGINE_NAME),
                );
                break;
            };

            // Fresh resolution on every hop: a hostname that re-binds between
            // hops is re-evaluated, and the connection is pinned to an
            // address the policy approved at this moment.
            let addresses = match self.resolver.resolve(&host).await {
                Ok(addresses) => addresses,
                Err(error) => {
                    if hop_index == 0 {
                        diagnostics.push(
                            Diagnostic::error("dast.resolution_failed", error.public_message())
                                .with_engine(checks::ENGINE_NAME),
                        );
                    } else {
                        diagnostics.push(
                            Diagnostic::warning(
                                "dast.hop_resolution_failed",
                                error.public_message(),
                            )
                            .with_engine(checks::ENGINE_NAME)
                            .with_context(redact_host(&ctx.redactor(), &host)),
                        );
                    }
                    break;
                }
            };
            let (pinned, _class) = match policy.pick_allowed_address(&host, &addresses) {
                Ok(pinned) => pinned,
                Err(prohibited) => return Err(policy_error(&prohibited)),
            };

            requests_issued += 1;
            let response = match self.client.get(&current, Some(pinned)).await {
                Ok(response) => response,
                Err(error) => {
                    let code = if hop_index == 0 {
                        "dast.request_failed"
                    } else {
                        "dast.hop_request_failed"
                    };
                    let level = if hop_index == 0 {
                        DiagnosticLevel::Error
                    } else {
                        DiagnosticLevel::Warning
                    };
                    diagnostics.push(
                        Diagnostic::new(level, code, error.public_message())
                            .with_engine(checks::ENGINE_NAME)
                            .with_context(redact_host(&ctx.redactor(), &host)),
                    );
                    break;
                }
            };
            if response.body_truncated {
                truncated_responses += 1;
            }
            target_reachable = hop_index == 0 || target_reachable;
            let scheme = current.scheme().to_string();
            let request_url = current.clone();
            hops.push(ObservedHop {
                request_scheme: scheme,
                response,
            });

            let Some(location) = hops.last().and_then(|hop| {
                if hop.response.is_redirect() {
                    hop.response.header("location").map(str::to_string)
                } else {
                    None
                }
            }) else {
                break;
            };

            let next = match resolve_redirect(&request_url, &location) {
                Ok(next) => next,
                Err(message) => {
                    diagnostics.push(
                        Diagnostic::warning("dast.invalid_redirect", message)
                            .with_engine(checks::ENGINE_NAME),
                    );
                    break;
                }
            };
            if let Err(prohibited) = policy.validate_url(&next) {
                diagnostics.push(
                    Diagnostic::warning(
                        "dast.redirect_blocked_by_policy",
                        format!(
                            "redirect destination rejected by network policy: {}",
                            prohibited.reason
                        ),
                    )
                    .with_engine(checks::ENGINE_NAME),
                );
                break;
            }
            if hop_index + 1 >= max_hops {
                diagnostics.push(
                    Diagnostic::warning(
                        "dast.redirect_limit_reached",
                        "redirect limit reached; chain truncated",
                    )
                    .with_engine(checks::ENGINE_NAME),
                );
                break;
            }
            current = next;
        }

        // Bounded TLS observations: the initial target and the final response,
        // when reached over HTTPS. Both are resolved and pinned like any hop.
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| i64::try_from(duration.as_secs()).unwrap_or(0))
            .unwrap_or(0);
        let mut tls_observations: Vec<(String, crate::client::TlsInfo)> = Vec::new();
        let mut tls_candidates: Vec<(String, Option<std::net::IpAddr>)> = Vec::new();
        if initial_scheme(url) == "https" {
            let initial_url = url.trim_end_matches('/').to_string();
            let pinned = self.resolve_pinned(&policy, &initial_url).await;
            tls_candidates.push((initial_url, pinned));
        }
        if let Some(last) = hops.last() {
            if last.request_scheme == "https" {
                let final_url = last.response.url.trim_end_matches('/').to_string();
                if !tls_candidates
                    .iter()
                    .any(|(candidate, _)| *candidate == final_url)
                {
                    let pinned = self.resolve_pinned(&policy, &final_url).await;
                    tls_candidates.push((final_url, pinned));
                }
            }
        }
        for (tls_url, pinned) in tls_candidates {
            ctx.checkpoint()?;
            let Ok(parsed) = Url::parse(&tls_url) else {
                continue;
            };
            let Some(host) = parsed.host_str().map(str::to_string) else {
                continue;
            };
            requests_issued += 1;
            match self.client.tls_info(&parsed, pinned).await {
                Ok(info) => tls_observations.push((tls_url.clone(), info)),
                Err(error) => diagnostics.push(
                    Diagnostic::warning(
                        "dast.tls_inspection_failed",
                        format!(
                            "TLS inspection did not complete: {}",
                            error.public_message()
                        ),
                    )
                    .with_engine(checks::ENGINE_NAME)
                    .with_context(redact_host(&ctx.redactor(), &host)),
                ),
            }
        }

        let findings = checks::evaluate(&hops, &tls_observations, now_unix);

        let mut output = EngineOutput::new();
        for finding in findings {
            output = output.with_finding(finding);
        }
        for diagnostic in diagnostics {
            output = output.with_diagnostic(diagnostic);
        }
        output = output
            .with_metadata("dast.requests_issued", requests_issued.to_string())
            .with_metadata("dast.responses_inspected", hops.len().to_string())
            .with_metadata("dast.target_reachable", target_reachable.to_string())
            .with_metadata("dast.truncated_responses", truncated_responses.to_string())
            .with_metadata("dast.tls_observations", tls_observations.len().to_string())
            .with_metadata("limitations", DAST_LIMITATIONS);
        Ok(output)
    }
}

fn initial_scheme(url: &str) -> String {
    Url::parse(url)
        .map(|parsed| parsed.scheme().to_string())
        .unwrap_or_default()
}

impl DastEngine {
    /// Resolve a URL's host and pick a policy-approved address for pinning.
    /// Fails soft: TLS observation degrades to a diagnostic.
    async fn resolve_pinned(
        &self,
        policy: &NetworkPolicy,
        url_text: &str,
    ) -> Option<std::net::IpAddr> {
        let parsed = Url::parse(url_text).ok()?;
        let host = parsed.host_str()?;
        let addresses = self.resolver.resolve(host).await.ok()?;
        policy
            .pick_allowed_address(host, &addresses)
            .ok()
            .map(|(ip, _)| ip)
    }
}

fn resolve_redirect(current: &Url, location: &str) -> std::result::Result<Url, String> {
    if location.is_empty() || location.chars().any(char::is_control) {
        return Err("redirect location is empty or contains control characters".into());
    }
    // Join handles relative locations; the result is fully re-validated by
    // the caller before any connection is made.
    current
        .join(location)
        .map_err(|err| format!("invalid redirect location: {err}"))
}

fn redact_host(redactor: &rss_core::Redactor, host: &str) -> String {
    redactor.redact_text(host)
}

fn policy_error(prohibited: &Prohibited) -> RssError {
    RssError::Forbidden(prohibited.reason.to_string())
}
