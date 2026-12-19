//! Software composition analysis engine backed by OSV advisory data.
//!
//! The engine inventories supported Cargo and npm dependencies from the
//! repository snapshot, queries OSV with a bounded HTTP client, persists a
//! fresh/stale-aware local cache, matches advisories deterministically and
//! emits findings with advisory evidence and remediation guidance. Unsupported
//! ecosystems, unresolved lockfiles, malformed files and unavailable or stale
//! advisory data are reported explicitly.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use async_trait::async_trait;
use time::OffsetDateTime;

use rss_core::clock::format_rfc3339;
use rss_core::context::{ScanContext, ScanTarget};
use rss_core::engine::{Engine, EngineOutput, ScanInput};
use rss_core::error::{Result, RssError};
use rss_core::model::{Diagnostic, Evidence, Finding, Location, RuleMetadata};
use rss_core::paths::default_advisory_cache_path;

use crate::advisory::{evaluate_advisory, is_valid_advisory_id, AdvisoryMatch};
use crate::cache::{
    age_seconds, is_fresh, load_cache, save_cache, AdvisoryCache, CacheAdvisory, CacheQuery,
};
use crate::client::{await_bounded, OsvClient, OsvQuery, MAX_VULN_IDS_PER_QUERY};
use crate::inventory::{build_inventory, Ecosystem, InventoryPackage};
use crate::rules::{self, ENGINE_NAME};

/// Maximum number of vulnerability findings retained per scan.
pub const MAX_SCA_FINDINGS: usize = 10_000;
/// Maximum number of new advisory details fetched from OSV per scan.
pub const MAX_ADVISORY_DETAIL_FETCHES: usize = 2_000;

/// Engine limitations included in every scan report when this engine runs.
pub const SCA_LIMITATIONS: &str = "Software composition analysis inventories Cargo (crates.io) and npm registry dependencies from supported manifests and lockfiles; direct/transitive classification and resolved versions rely on those files.\n\
Dependencies without a supported lockfile, local/workspace/git/file/path dependencies and unsupported ecosystems are reported explicitly but are not matched against advisories.\n\
Advisory data is obtained from OSV (querybatch plus per-advisory detail lookups) and cached locally; results reflect advisory data available at scan time and may be stale or incomplete when offline, when cached data is older than sca.fresh_hours, or when network requests fail.\n\
Matching evaluates OSV affected package identity with explicit version lists and SEMVER range events only; withdrawn advisories and non-SEMVER range types are skipped and reported.\n\
Severity is taken from advisory database_specific/ecosystem_specific severity labels when present, normalized to critical/high/medium/low/informational, and otherwise defaults to medium with the severity source recorded in finding evidence.\n\
License values are copied from npm lockfile entries when present and are not classified or interpreted; Cargo lockfiles do not carry license metadata. License metadata is inventory information only, not legal advice, and must be reviewed separately.\n\
A clean SCA report does not prove dependencies are free of vulnerabilities or supply-chain compromise; review findings, referenced advisories and fixed versions before upgrading.";

#[derive(Debug, Clone, PartialEq, Eq)]
struct QueryTarget {
    ecosystem: Ecosystem,
    name: String,
    version: String,
}

impl QueryTarget {
    fn query(&self, page_token: Option<String>) -> OsvQuery {
        OsvQuery {
            package: crate::client::QueryPackage {
                ecosystem: self.ecosystem.osv_name().to_string(),
                name: self.name.clone(),
            },
            version: self.version.clone(),
            page_token,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Freshness {
    Fresh,
    Stale,
    Incomplete,
    Unavailable,
    NotApplicable,
}

impl Freshness {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::Stale => "stale",
            Self::Incomplete => "incomplete",
            Self::Unavailable => "unavailable",
            Self::NotApplicable => "not_applicable",
        }
    }
}

/// Software composition analysis engine for Cargo and npm dependencies.
#[derive(Debug, Clone, Copy, Default)]
pub struct ScaEngine;

impl ScaEngine {
    pub fn new() -> Self {
        Self
    }

    /// Shipped SCA rule metadata.
    pub fn rules(&self) -> Vec<RuleMetadata> {
        rules::rules()
    }
}

#[async_trait]
impl Engine for ScaEngine {
    fn name(&self) -> &'static str {
        ENGINE_NAME
    }

    fn description(&self) -> &'static str {
        "OSV-backed dependency inventory and vulnerability matching for Cargo and npm manifests/lockfiles."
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
            RssError::InvalidInput("sca engine requires a repository snapshot".into())
        })?;
        let config = &ctx.config.sca;
        let redactor = ctx.redactor();
        let mut output = EngineOutput::new();

        let inventory = build_inventory(snapshot, &mut || ctx.checkpoint())?;
        output
            .diagnostics
            .extend(inventory.diagnostics.iter().cloned());

        let source_url = config.osv_base_url.trim_end_matches('/').to_string();
        let now = OffsetDateTime::now_utc();
        let now_text = format_rfc3339(now);
        let cache_path: PathBuf = config
            .cache_path
            .as_ref()
            .map(PathBuf::from)
            .unwrap_or_else(default_advisory_cache_path);

        let loaded = load_cache(&cache_path, &source_url).await;
        let mut cache: AdvisoryCache = loaded.cache;
        let cache_load_status = loaded.status;
        let cache_writable = loaded.writable;
        if let Some(detail) = loaded.detail {
            output.diagnostics.push(
                Diagnostic::warning(
                    "sca.cache_unusable",
                    format!(
                        "local advisory cache was ignored: {}; fresh OSV data is required for current results",
                        redactor.redact_text(&detail)
                    ),
                )
                .with_engine(ENGINE_NAME)
                .with_context(cache_path.display().to_string()),
            );
        }
        let mut cache_dirty = false;

        // Unique package-version queries in deterministic order.
        let mut unique: BTreeMap<String, QueryTarget> = BTreeMap::new();
        for package in inventory
            .packages
            .iter()
            .filter(|package| package.resolved && package.advisory_queryable)
        {
            unique
                .entry(package.query_key())
                .or_insert_with(|| QueryTarget {
                    ecosystem: package.ecosystem,
                    name: package.name.clone(),
                    version: package.version.clone(),
                });
        }
        let total_queries = unique.len();

        let mut used: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut stale_keys: Vec<String> = Vec::new();
        let mut missing_keys: Vec<String> = Vec::new();
        let mut missing_detail_ids: BTreeSet<String> = BTreeSet::new();
        let mut cache_hits = 0usize;
        let mut network_queries = 0usize;
        let mut query_failures = 0usize;
        let mut network_query_calls = 0usize;
        let mut details_fetched = 0usize;
        let mut details_failed = 0usize;
        let mut details_limit_hit = false;
        let mut details_aborted = false;

        if !unique.is_empty() {
            if config.offline {
                for key in unique.keys() {
                    match cached_query_ids(&cache, key, &source_url) {
                        Some((ids, queried_at)) => {
                            cache_hits += 1;
                            if !is_fresh(&queried_at, now, config.fresh_hours) {
                                stale_keys.push(key.clone());
                            }
                            for id in &ids {
                                if !cache.advisories.contains_key(id) {
                                    missing_detail_ids.insert(id.clone());
                                }
                            }
                            used.insert(key.clone(), ids);
                        }
                        None => missing_keys.push(key.clone()),
                    }
                }
                if !missing_keys.is_empty() {
                    output.diagnostics.push(
                        Diagnostic::warning(
                            "sca.offline_cache_missing",
                            format!(
                                "offline mode: no cached OSV advisory result is available for {} of {} queried package version(s); those dependencies were not checked for vulnerabilities",
                                missing_keys.len(),
                                total_queries
                            ),
                        )
                        .with_engine(ENGINE_NAME),
                    );
                }
                if !stale_keys.is_empty() {
                    output.diagnostics.push(
                        Diagnostic::warning(
                            "sca.advisory_data_stale",
                            format!(
                                "offline mode: cached OSV advisory results for {} package version(s) are older than sca.fresh_hours ({}h); results may be outdated",
                                stale_keys.len(),
                                config.fresh_hours
                            ),
                        )
                        .with_engine(ENGINE_NAME),
                    );
                }
            } else {
                let client = match OsvClient::new(&source_url, config.timeout_seconds) {
                    Ok(client) => Some(client),
                    Err(reason) => {
                        output.diagnostics.push(
                            Diagnostic::warning(
                                "sca.advisory_source_unavailable",
                                format!(
                                    "OSV source could not be used ({}); only cached advisory data was considered",
                                    redactor.redact_text(&reason)
                                ),
                            )
                            .with_engine(ENGINE_NAME),
                        );
                        None
                    }
                };

                let mut to_query: Vec<(String, OsvQuery)> = Vec::new();
                for (key, target) in &unique {
                    let cached = cached_query_ids(&cache, key, &source_url);
                    let is_cached_fresh = cached
                        .as_ref()
                        .map(|(_, queried_at)| is_fresh(queried_at, now, config.fresh_hours))
                        .unwrap_or(false);
                    if let (Some((ids, _)), true) = (&cached, is_cached_fresh) {
                        cache_hits += 1;
                        used.insert(key.clone(), ids.clone());
                        continue;
                    }
                    if client.is_some() {
                        to_query.push((key.clone(), target.query(None)));
                    } else {
                        match cached {
                            Some((ids, queried_at)) => {
                                cache_hits += 1;
                                if !is_fresh(&queried_at, now, config.fresh_hours) {
                                    stale_keys.push(key.clone());
                                }
                                for id in &ids {
                                    if !cache.advisories.contains_key(id) {
                                        missing_detail_ids.insert(id.clone());
                                    }
                                }
                                used.insert(key.clone(), ids);
                            }
                            None => missing_keys.push(key.clone()),
                        }
                    }
                }

                if let Some(client) = &client {
                    let mut batch_query_failed = false;
                    if to_query.is_empty() {
                        // All queries were fresh cache hits; check detail presence.
                        for (key, ids) in &used {
                            let _ = key;
                            for id in ids {
                                if !cache.advisories.contains_key(id) {
                                    missing_detail_ids.insert(id.clone());
                                }
                            }
                        }
                    } else {
                        network_query_calls += 1;
                        let queries: Vec<OsvQuery> =
                            to_query.iter().map(|(_, query)| query.clone()).collect();
                        let result = await_bounded(ctx, client.query_batch(&queries)).await?;
                        match result {
                            Ok(results) => {
                                for ((key, _), refs) in to_query.iter().zip(results) {
                                    let mut ids: Vec<String> =
                                        refs.iter().map(|reference| reference.id.clone()).collect();
                                    ids.sort();
                                    ids.dedup();
                                    network_queries += 1;
                                    cache.queries.insert(
                                        key.clone(),
                                        CacheQuery {
                                            queried_at: now_text.clone(),
                                            source_url: source_url.clone(),
                                            vuln_ids: ids.clone(),
                                        },
                                    );
                                    cache_dirty = true;
                                    used.insert(key.clone(), ids.clone());
                                    for reference in refs {
                                        if !cache.advisories.contains_key(&reference.id) {
                                            missing_detail_ids.insert(reference.id);
                                        } else if let Some(modified) = reference.modified {
                                            let cached_modified = cache
                                                .advisories
                                                .get(&reference.id)
                                                .and_then(|entry| entry.modified.as_deref());
                                            if cached_modified != Some(modified.as_str()) {
                                                missing_detail_ids.insert(reference.id);
                                            }
                                        }
                                    }
                                }
                            }
                            Err(reason) => {
                                let reason = redactor.redact_text(&reason);
                                batch_query_failed = true;
                                query_failures += to_query.len();
                                output.diagnostics.push(
                                    Diagnostic::warning(
                                        "sca.advisory_source_unavailable",
                                        format!(
                                            "OSV query failed for {} package version(s) ({}); cached advisory data was used where available and uncovered dependencies were not checked",
                                            to_query.len(),
                                            reason
                                        ),
                                    )
                                    .with_engine(ENGINE_NAME),
                                );
                                for (key, _) in &to_query {
                                    match cached_query_ids(&cache, key, &source_url) {
                                        Some((ids, queried_at)) => {
                                            cache_hits += 1;
                                            if !is_fresh(&queried_at, now, config.fresh_hours) {
                                                stale_keys.push(key.clone());
                                            }
                                            for id in &ids {
                                                if !cache.advisories.contains_key(id) {
                                                    missing_detail_ids.insert(id.clone());
                                                }
                                            }
                                            used.insert(key.clone(), ids);
                                        }
                                        None => missing_keys.push(key.clone()),
                                    }
                                }
                            }
                        }
                    }

                    // Fetch advisory details missing from cache only when the
                    // batch query phase did not fail due to source unavailability.
                    if !batch_query_failed {
                        let mut pending_details: BTreeSet<String> = missing_detail_ids.clone();
                        pending_details.extend(
                            used.values()
                                .flat_map(|ids| ids.iter().cloned())
                                .filter(|id| !cache.advisories.contains_key(id)),
                        );
                        let mut consecutive_detail_failures = 0usize;
                        for id in pending_details {
                            ctx.checkpoint()?;
                            if details_fetched + details_failed >= MAX_ADVISORY_DETAIL_FETCHES {
                                details_limit_hit = true;
                                break;
                            }
                            let result =
                                await_bounded(ctx, client.fetch_vulnerability(&id)).await?;
                            match result {
                                Ok(advisory) => {
                                    cache.advisories.insert(
                                        id.clone(),
                                        CacheAdvisory {
                                            fetched_at: now_text.clone(),
                                            modified: advisory.modified.clone(),
                                            advisory,
                                        },
                                    );
                                    missing_detail_ids.remove(&id);
                                    details_fetched += 1;
                                    consecutive_detail_failures = 0;
                                    cache_dirty = true;
                                }
                                Err(reason) => {
                                    details_failed += 1;
                                    consecutive_detail_failures += 1;
                                    if details_failed == 1 {
                                        output.diagnostics.push(
                                            Diagnostic::warning(
                                                "sca.advisory_detail_unavailable",
                                                format!(
                                                    "failed to fetch one or more OSV advisory detail records ({}) ; affected advisories could not be fully evaluated or cached",
                                                    redactor.redact_text(&reason)
                                                ),
                                            )
                                            .with_engine(ENGINE_NAME),
                                        );
                                    }
                                    if consecutive_detail_failures >= 3 {
                                        details_aborted = true;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                } else {
                    // No client: all non-fresh cached queries were handled above and
                    // missing keys need a coverage warning.
                    for ids in used.values() {
                        for id in ids {
                            if !cache.advisories.contains_key(id) {
                                missing_detail_ids.insert(id.clone());
                            }
                        }
                    }
                }

                if !missing_keys.is_empty() {
                    output.diagnostics.push(
                        Diagnostic::warning(
                            "sca.advisory_coverage_incomplete",
                            format!(
                                "OSV advisory data was unavailable for {} of {} queried package version(s); those dependencies were not checked for vulnerabilities",
                                missing_keys.len(),
                                total_queries
                            ),
                        )
                        .with_engine(ENGINE_NAME),
                    );
                }
                if !stale_keys.is_empty() {
                    output.diagnostics.push(
                        Diagnostic::warning(
                            "sca.advisory_data_stale",
                            format!(
                                "cached OSV advisory results older than sca.fresh_hours ({}h) were used for {} package version(s) because refreshed data was unavailable; results may be outdated",
                                config.fresh_hours,
                                stale_keys.len()
                            ),
                        )
                        .with_engine(ENGINE_NAME),
                    );
                }
            }
        }

        // Determine data completeness for metadata and evidence before saving.
        let mut unresolved_detail_ids: BTreeSet<String> = BTreeSet::new();
        for ids in used.values() {
            for id in ids {
                if !cache.advisories.contains_key(id) {
                    unresolved_detail_ids.insert(id.clone());
                }
            }
        }
        for id in &unresolved_detail_ids {
            missing_detail_ids.insert(id.clone());
        }
        if !missing_detail_ids.is_empty() {
            let shown: Vec<&str> = missing_detail_ids
                .iter()
                .take(5)
                .map(String::as_str)
                .collect();
            output.diagnostics.push(
                Diagnostic::warning(
                    "sca.advisory_details_missing",
                    format!(
                        "{} referenced OSV advisory detail record(s) were unavailable and could not be evaluated or cached",
                        missing_detail_ids.len()
                    ),
                )
                .with_engine(ENGINE_NAME)
                .with_context(shown.join(", ")),
            );
        }
        if details_limit_hit {
            output.diagnostics.push(
                Diagnostic::warning(
                    "sca.advisory_detail_limit",
                    format!(
                        "advisory detail fetch limit of {MAX_ADVISORY_DETAIL_FETCHES} records was reached; remaining advisories were not fetched"
                    ),
                )
                .with_engine(ENGINE_NAME),
            );
        }
        if details_aborted {
            output.diagnostics.push(
                Diagnostic::warning(
                    "sca.advisory_detail_fetch_aborted",
                    "advisory detail fetching stopped after repeated OSV request failures; remaining advisories were not fetched"
                        .to_string(),
                )
                .with_engine(ENGINE_NAME),
            );
        }

        let missing_query_count = missing_keys.len();
        let stale_query_count = stale_keys.len();
        let freshness = if total_queries == 0 {
            Freshness::NotApplicable
        } else if missing_query_count == total_queries {
            Freshness::Unavailable
        } else if missing_query_count > 0
            || !missing_detail_ids.is_empty()
            || details_failed > 0
            || details_limit_hit
        {
            Freshness::Incomplete
        } else if stale_query_count > 0 {
            Freshness::Stale
        } else {
            Freshness::Fresh
        };

        if cache_dirty {
            if cache_writable {
                cache.updated_at = Some(now_text.clone());
                if let Err(reason) = save_cache(&cache_path, &cache).await {
                    output.diagnostics.push(
                        Diagnostic::warning(
                            "sca.cache_write_failed",
                            format!(
                                "fresh OSV advisory data could not be persisted to the local cache: {}",
                                redactor.redact_text(&reason)
                            ),
                        )
                        .with_engine(ENGINE_NAME)
                        .with_context(cache_path.display().to_string()),
                    );
                }
            } else {
                output.diagnostics.push(
                    Diagnostic::warning(
                        "sca.cache_not_writable",
                        "fresh OSV advisory data was not persisted because the existing local cache file could not be safely replaced",
                    )
                    .with_engine(ENGINE_NAME)
                    .with_context(cache_path.display().to_string()),
                );
            }
        }

        // Evaluate advisories against every inventoried package version.
        let mut findings: Vec<Finding> = Vec::new();
        let mut matched_by_key: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut advisories_evaluated = 0usize;
        let mut advisories_matched = 0usize;
        let mut advisories_withdrawn = 0usize;
        let mut unsupported_range_types: BTreeSet<String> = BTreeSet::new();
        let mut unparseable_range_ids: BTreeSet<String> = BTreeSet::new();
        let mut unparseable_version_ids: BTreeSet<String> = BTreeSet::new();
        let mut findings_limit_hit = false;

        'packages: for package in &inventory.packages {
            ctx.checkpoint()?;
            if !package.resolved || !package.advisory_queryable {
                continue;
            }
            let key = package.query_key();
            let Some(ids) = used.get(&key) else {
                continue;
            };
            for advisory_id in ids {
                ctx.checkpoint()?;
                if findings.len() >= MAX_SCA_FINDINGS {
                    findings_limit_hit = true;
                    break 'packages;
                }
                let Some(cached) = cache.advisories.get(advisory_id) else {
                    continue;
                };
                let evaluation = evaluate_advisory(
                    package.ecosystem,
                    &package.name,
                    &package.version,
                    &cached.advisory,
                );
                advisories_evaluated += 1;
                if evaluation.withdrawn {
                    advisories_withdrawn += 1;
                    continue;
                }
                for range_type in &evaluation.unsupported_range_types {
                    unsupported_range_types.insert(range_type.clone());
                }
                if evaluation.unparseable_ranges {
                    unparseable_range_ids.insert(advisory_id.clone());
                }
                if evaluation.unparseable_installed_version {
                    unparseable_version_ids.insert(advisory_id.clone());
                }
                let Some(matched) = evaluation.matched else {
                    continue;
                };
                advisories_matched += 1;
                let finding = build_finding(package, &matched, &source_url, freshness, &redactor);
                findings.push(finding);
                matched_by_key
                    .entry(key.clone())
                    .or_default()
                    .push(advisory_id.clone());
                if findings.len() >= MAX_SCA_FINDINGS {
                    findings_limit_hit = true;
                    break 'packages;
                }
            }
        }

        if findings_limit_hit {
            output.diagnostics.push(
                Diagnostic::warning(
                    "sca.findings_limit",
                    format!(
                        "SCA finding limit of {MAX_SCA_FINDINGS} was reached; remaining advisory matches were not reported"
                    ),
                )
                .with_engine(ENGINE_NAME),
            );
        }
        if !unsupported_range_types.is_empty() {
            let listed: Vec<&str> = unsupported_range_types
                .iter()
                .take(10)
                .map(String::as_str)
                .collect();
            output.diagnostics.push(
                Diagnostic::warning(
                    "sca.unsupported_range_type",
                    "one or more OSV advisories use range types that this release does not evaluate; only SEMVER ranges and explicit version lists are matched",
                )
                .with_engine(ENGINE_NAME)
                .with_context(listed.join(", ")),
            );
        }
        if !unparseable_range_ids.is_empty() {
            output.diagnostics.push(
                Diagnostic::warning(
                    "sca.unparseable_range",
                    format!(
                        "{} OSV advisory SEMVER range(s) could not be parsed and were not evaluated",
                        unparseable_range_ids.len()
                    ),
                )
                .with_engine(ENGINE_NAME)
                .with_context(join_limited(unparseable_range_ids.iter(), 5)),
            );
        }
        if !unparseable_version_ids.is_empty() {
            output.diagnostics.push(
                Diagnostic::warning(
                    "sca.unparseable_version",
                    format!(
                        "{} advisory match(es) could not be evaluated because the installed dependency version is not strict SemVer",
                        unparseable_version_ids.len()
                    ),
                )
                .with_engine(ENGINE_NAME)
                .with_context(join_limited(unparseable_version_ids.iter(), 5)),
            );
        }

        // Apply matched advisory IDs to the dependency inventory.
        let mut dependencies = Vec::with_capacity(inventory.packages.len());
        for package in &inventory.packages {
            let mut dependency = package.to_dependency();
            let key = package.query_key();
            if let Some(ids) = matched_by_key.get(&key) {
                let mut matched_ids = ids.clone();
                matched_ids.sort();
                matched_ids.dedup();
                dependency.advisory_ids = matched_ids;
            }
            dependencies.push(dependency);
        }
        output.dependencies = dependencies;

        // Cache metadata and inventory metadata.
        let cache_age = cache
            .updated_at
            .as_deref()
            .and_then(|timestamp| age_seconds(timestamp, now));
        let cache_age_text = cache_age
            .map(|seconds| seconds.to_string())
            .unwrap_or_else(|| "unknown".to_string());
        let updated_at = cache
            .updated_at
            .clone()
            .unwrap_or_else(|| "never".to_string());
        let packages_queryable = inventory.queryable_count();
        let packages_without_data = inventory
            .packages
            .iter()
            .filter(|package| {
                package.resolved
                    && package.advisory_queryable
                    && !used.contains_key(&package.query_key())
            })
            .count();
        let advisory_details_missing = missing_detail_ids.len();

        output = output
            .with_metadata("sca.advisory_source", "OSV")
            .with_metadata("sca.osv_base_url", source_url.clone())
            .with_metadata("sca.offline", config.offline.to_string())
            .with_metadata("sca.fresh_hours", config.fresh_hours.to_string())
            .with_metadata("sca.cache_path", cache_path.display().to_string())
            .with_metadata("sca.cache_status", cache_load_status.as_str())
            .with_metadata("sca.cache_updated_at", updated_at)
            .with_metadata("sca.cache_age_seconds", cache_age_text)
            .with_metadata("sca.cache_queries_stored", cache.queries.len().to_string())
            .with_metadata("sca.advisories_cached", cache.advisories.len().to_string())
            .with_metadata("sca.data_freshness", freshness.as_str())
            .with_metadata("sca.queries_total", total_queries.to_string())
            .with_metadata("sca.queries_cache_hits", cache_hits.to_string())
            .with_metadata("sca.queries_from_network", network_queries.to_string())
            .with_metadata("sca.queries_failed", query_failures.to_string())
            .with_metadata("sca.queries_missing", missing_query_count.to_string())
            .with_metadata("sca.queries_stale_cached", stale_query_count.to_string())
            .with_metadata("sca.network_query_calls", network_query_calls.to_string())
            .with_metadata("sca.advisory_details_fetched", details_fetched.to_string())
            .with_metadata("sca.advisory_details_failed", details_failed.to_string())
            .with_metadata(
                "sca.advisory_details_missing",
                advisory_details_missing.to_string(),
            )
            .with_metadata(
                "sca.packages_inventoried",
                inventory.packages.len().to_string(),
            )
            .with_metadata(
                "sca.packages_resolved",
                inventory
                    .packages
                    .iter()
                    .filter(|package| package.resolved)
                    .count()
                    .to_string(),
            )
            .with_metadata("sca.packages_queryable", packages_queryable.to_string())
            .with_metadata(
                "sca.packages_with_license",
                inventory
                    .packages
                    .iter()
                    .filter(|package| package.license.is_some())
                    .count()
                    .to_string(),
            )
            .with_metadata(
                "sca.packages_without_advisory_data",
                packages_without_data.to_string(),
            )
            .with_metadata(
                "sca.packages_unresolved",
                inventory.unresolved_packages.to_string(),
            )
            .with_metadata(
                "sca.packages_non_registry",
                inventory.non_registry_packages.to_string(),
            )
            .with_metadata(
                "sca.packages_local_skipped",
                inventory.local_packages_skipped.to_string(),
            )
            .with_metadata(
                "sca.manifests_parsed",
                inventory.manifests_parsed.to_string(),
            )
            .with_metadata(
                "sca.lockfiles_parsed",
                inventory.lockfiles_parsed.to_string(),
            )
            .with_metadata(
                "sca.unsupported_files",
                inventory.unsupported_files.to_string(),
            )
            .with_metadata("sca.inventory_truncated", inventory.truncated.to_string())
            .with_metadata("sca.advisories_evaluated", advisories_evaluated.to_string())
            .with_metadata("sca.advisories_matched", advisories_matched.to_string())
            .with_metadata("sca.advisories_withdrawn", advisories_withdrawn.to_string())
            .with_metadata("sca.findings", findings.len().to_string())
            .with_metadata("sca.rule_set_version", rss_core::version::RULE_SET_VERSION)
            .with_metadata("limitations", SCA_LIMITATIONS);

        output.findings = findings;
        Ok(output)
    }
}

fn cached_query_ids(
    cache: &AdvisoryCache,
    key: &str,
    source_url: &str,
) -> Option<(Vec<String>, String)> {
    let query = cache.queries.get(key)?;
    if query.source_url.trim_end_matches('/') != source_url.trim_end_matches('/') {
        return None;
    }
    if query.vuln_ids.len() > MAX_VULN_IDS_PER_QUERY {
        return None;
    }
    let mut ids = Vec::new();
    for id in &query.vuln_ids {
        let trimmed = id.trim();
        if is_valid_advisory_id(trimmed)
            && trimmed != "."
            && trimmed != ".."
            && !ids.iter().any(|existing: &String| existing == trimmed)
        {
            ids.push(trimmed.to_string());
        }
    }
    ids.sort();
    Some((ids, query.queried_at.clone()))
}

fn join_limited<'a>(items: impl Iterator<Item = &'a String>, limit: usize) -> String {
    let mut output = Vec::new();
    for item in items.take(limit) {
        output.push(item.as_str());
    }
    output.join(", ")
}

fn build_finding(
    package: &InventoryPackage,
    matched: &AdvisoryMatch,
    source_url: &str,
    freshness: Freshness,
    redactor: &rss_core::redact::Redactor,
) -> Finding {
    let rule = rules::metadata_for_severity(matched.severity);
    let affected_ranges = if matched.affected_ranges.is_empty() {
        "not described".to_string()
    } else {
        matched.affected_ranges.join("; ")
    };
    let fixed_versions = if matched.fixed_versions.is_empty() {
        "none listed".to_string()
    } else {
        matched.fixed_versions.join(", ")
    };
    let ecosystem = package.ecosystem.osv_name();
    let summary = redactor.redact_text(&format!(
        "Dependency {} {} (ecosystem: {}) is affected by OSV advisory {}: affected range {}; severity {} ({}); fixed versions: {}; data freshness: {}.",
        package.name,
        package.version,
        ecosystem,
        matched.advisory_id,
        affected_ranges,
        matched.severity,
        matched.severity_source,
        fixed_versions,
        freshness.as_str()
    ));
    let mut evidence = Evidence::new(summary)
        .with_attribute("advisory_id", matched.advisory_id.clone())
        .with_attribute("advisory_source", "OSV")
        .with_attribute("advisory_source_url", redactor.redact_url(source_url))
        .with_attribute("ecosystem", ecosystem)
        .with_attribute("package", package.name.clone())
        .with_attribute("installed_version", package.version.clone())
        .with_attribute("direct_dependency", package.direct.to_string())
        .with_attribute("source_path", package.source_path.clone())
        .with_attribute("affected_ranges", affected_ranges)
        .with_attribute("fixed_versions", fixed_versions.clone())
        .with_attribute("severity_source", matched.severity_source.clone())
        .with_attribute("data_freshness", freshness.as_str())
        .with_attribute("license_status", "not_evaluated");
    if let Some(version) = &matched.remediation_version {
        evidence = evidence.with_attribute("remediation_version", version.clone());
    }
    if let Some(modified) = &matched.advisory_modified {
        evidence = evidence.with_attribute("advisory_modified", modified.clone());
    }
    if let Some(published) = &matched.advisory_published {
        evidence = evidence.with_attribute("advisory_published", published.clone());
    }
    if !matched.aliases.is_empty() {
        evidence = evidence.with_attribute("aliases", matched.aliases.join(", "));
    }
    if let Some(advisory_summary) = &matched.summary {
        evidence = evidence
            .with_snippet(redactor.redact_text(&format!("Advisory summary: {}", advisory_summary)));
    }
    evidence = evidence.with_snippet(format!(
        "Evidence source: OSV ({}); advisory identifier {}, modified {}; cache/data freshness {}.",
        redactor.redact_url(source_url),
        matched.advisory_id,
        matched.advisory_modified.as_deref().unwrap_or("unknown"),
        freshness.as_str()
    ));

    let location = Location::package(
        ecosystem,
        package.name.clone(),
        package.version.clone(),
        Some(package.source_path.clone()),
    );
    let remediation = if let Some(version) = &matched.remediation_version {
        redactor.redact_text(&format!(
            "Upgrade {} {} to {} or later (fixed versions listed by {}: {}); regenerate the lockfile, rerun the scan and deploy the updated dependency after compatibility review.",
            package.name, package.version, version, matched.advisory_id, fixed_versions
        ))
    } else {
        redactor.redact_text(&format!(
            "No fixed version is listed for {} affecting {} {}. Apply vendor mitigations or compensating controls, or replace/remove the dependency, and review the advisory references before deciding.",
            matched.advisory_id, package.name, package.version
        ))
    };
    let mut finding = Finding::from_rule(&rule, location, evidence, Some(&matched.advisory_id));
    finding.title = format!(
        "{} {} is affected by advisory {}",
        package.name, package.version, matched.advisory_id
    );
    finding.remediation = remediation;
    for reference in &matched.references {
        let reference = redactor.redact_url(reference);
        if finding.references.len() >= 12 {
            break;
        }
        if !finding.references.contains(&reference) {
            finding.references.push(reference);
        }
    }
    finding
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cached_query_ids_validate_source_and_ids() {
        let mut cache = AdvisoryCache::empty("https://api.osv.dev");
        cache.queries.insert(
            "npm|demo|1.0.0".into(),
            CacheQuery {
                queried_at: "2026-12-18T00:00:00Z".into(),
                source_url: "https://api.osv.dev".into(),
                vuln_ids: vec![
                    "GHSA-valid".into(),
                    "../invalid".into(),
                    "GHSA-valid".into(),
                ],
            },
        );
        let (ids, _) = cached_query_ids(&cache, "npm|demo|1.0.0", "https://api.osv.dev/").unwrap();
        assert_eq!(ids, vec!["GHSA-valid".to_string()]);
        assert!(cached_query_ids(&cache, "npm|demo|1.0.0", "https://mirror.test").is_none());
        assert!(cached_query_ids(&cache, "missing", "https://api.osv.dev").is_none());
    }

    #[test]
    fn freshness_labels_are_stable() {
        assert_eq!(Freshness::Fresh.as_str(), "fresh");
        assert_eq!(Freshness::Stale.as_str(), "stale");
        assert_eq!(Freshness::Incomplete.as_str(), "incomplete");
        assert_eq!(Freshness::Unavailable.as_str(), "unavailable");
        assert_eq!(Freshness::NotApplicable.as_str(), "not_applicable");
    }
}
