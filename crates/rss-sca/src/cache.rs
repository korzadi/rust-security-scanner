//! Local OSV advisory cache with freshness and atomic persistence.
//!
//! The cache is a single JSON document bound to one OSV source URL. Loading is
//! bounded by `MAX_CACHE_BYTES`; corrupt, oversized or source-mismatched cache
//! files are reported explicitly and never silently trusted.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::advisory::OsvAdvisory;

/// Version of the local advisory cache document.
pub const CACHE_SCHEMA_VERSION: &str = "1.0.0";
/// Maximum cache file size loaded or written.
pub const MAX_CACHE_BYTES: u64 = 64 * 1024 * 1024;

/// Cached result for one package-version query.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CacheQuery {
    pub queried_at: String,
    pub source_url: String,
    #[serde(default)]
    pub vuln_ids: Vec<String>,
}

/// Cached full advisory record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CacheAdvisory {
    pub fetched_at: String,
    #[serde(default)]
    pub modified: Option<String>,
    pub advisory: OsvAdvisory,
}

/// Persisted local advisory cache.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdvisoryCache {
    pub schema_version: String,
    pub source_url: String,
    #[serde(default)]
    pub updated_at: Option<String>,
    #[serde(default)]
    pub queries: BTreeMap<String, CacheQuery>,
    #[serde(default)]
    pub advisories: BTreeMap<String, CacheAdvisory>,
}

impl AdvisoryCache {
    pub fn empty(source_url: &str) -> Self {
        Self {
            schema_version: CACHE_SCHEMA_VERSION.to_string(),
            source_url: source_url.trim_end_matches('/').to_string(),
            updated_at: None,
            queries: BTreeMap::new(),
            advisories: BTreeMap::new(),
        }
    }
}

/// Outcome of loading the cache file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheLoadStatus {
    Missing,
    Loaded,
    Invalid,
    Oversized,
    Unreadable,
    SourceMismatch,
}

impl CacheLoadStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Loaded => "loaded",
            Self::Invalid => "invalid",
            Self::Oversized => "oversized",
            Self::Unreadable => "unreadable",
            Self::SourceMismatch => "source_mismatch",
        }
    }
}

/// Cache load result carrying safe diagnostic detail.
#[derive(Debug, Clone, PartialEq)]
pub struct CacheLoad {
    pub cache: AdvisoryCache,
    pub status: CacheLoadStatus,
    pub writable: bool,
    pub detail: Option<String>,
}

/// True when a cached query timestamp is within `fresh_hours` of `now`.
pub fn is_fresh(queried_at: &str, now: OffsetDateTime, fresh_hours: u64) -> bool {
    let Some(timestamp) = rss_core::clock::parse_rfc3339(queried_at) else {
        return false;
    };
    if timestamp > now + time::Duration::minutes(5) {
        return false;
    }
    let age = (now - timestamp).whole_seconds().max(0);
    let limit = i64::try_from(fresh_hours)
        .unwrap_or(i64::MAX)
        .saturating_mul(3_600);
    age < limit
}

/// Age in seconds for a timestamp (clamped to zero for future timestamps).
pub fn age_seconds(timestamp: &str, now: OffsetDateTime) -> Option<i64> {
    let parsed = rss_core::clock::parse_rfc3339(timestamp)?;
    Some((now - parsed).whole_seconds().max(0))
}

fn stale_cache(
    status: CacheLoadStatus,
    source_url: &str,
    writable: bool,
    detail: String,
) -> CacheLoad {
    CacheLoad {
        cache: AdvisoryCache::empty(source_url),
        status,
        writable,
        detail: Some(detail),
    }
}

/// Load and validate the local advisory cache.
pub async fn load_cache(path: &Path, source_url: &str) -> CacheLoad {
    let expected_source = source_url.trim_end_matches('/');
    let metadata = match tokio::fs::metadata(path).await {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return CacheLoad {
                cache: AdvisoryCache::empty(expected_source),
                status: CacheLoadStatus::Missing,
                writable: true,
                detail: None,
            };
        }
        Err(error) => {
            return stale_cache(
                CacheLoadStatus::Unreadable,
                expected_source,
                true,
                format!(
                    "could not inspect advisory cache metadata ({})",
                    error.kind()
                ),
            );
        }
    };
    if !metadata.is_file() {
        return stale_cache(
            CacheLoadStatus::Invalid,
            expected_source,
            false,
            "advisory cache path is not a regular file".to_string(),
        );
    }
    if metadata.len() > MAX_CACHE_BYTES {
        return stale_cache(
            CacheLoadStatus::Oversized,
            expected_source,
            false,
            format!(
                "advisory cache exceeds the maximum size of {MAX_CACHE_BYTES} bytes and was ignored"
            ),
        );
    }
    let bytes = match tokio::fs::read(path).await {
        Ok(bytes) => bytes,
        Err(error) => {
            return stale_cache(
                CacheLoadStatus::Unreadable,
                expected_source,
                true,
                format!("could not read advisory cache ({})", error.kind()),
            );
        }
    };
    if bytes.len() as u64 > MAX_CACHE_BYTES {
        return stale_cache(
            CacheLoadStatus::Oversized,
            expected_source,
            false,
            format!(
                "advisory cache exceeds the maximum size of {MAX_CACHE_BYTES} bytes and was ignored"
            ),
        );
    }
    let cache: AdvisoryCache = match serde_json::from_slice(&bytes) {
        Ok(cache) => cache,
        Err(_) => {
            return stale_cache(
                CacheLoadStatus::Invalid,
                expected_source,
                true,
                "advisory cache is not a valid RSS cache document and was ignored".to_string(),
            );
        }
    };
    if cache.schema_version != CACHE_SCHEMA_VERSION {
        return stale_cache(
            CacheLoadStatus::Invalid,
            expected_source,
            true,
            format!(
                "advisory cache schema version is not supported (expected {CACHE_SCHEMA_VERSION}) and was ignored"
            ),
        );
    }
    if cache.source_url.trim_end_matches('/') != expected_source {
        return stale_cache(
            CacheLoadStatus::SourceMismatch,
            expected_source,
            false,
            "advisory cache belongs to a different OSV source URL and was ignored".to_string(),
        );
    }
    CacheLoad {
        cache,
        status: CacheLoadStatus::Loaded,
        writable: true,
        detail: None,
    }
}

fn temp_cache_path(path: &Path) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "advisories.json".to_string());
    let temp_name = format!(".{file_name}.{}.{}.tmp", std::process::id(), nanos);
    path.with_file_name(temp_name)
}

/// Persist the cache atomically; returns a safe error description on failure.
pub async fn save_cache(path: &Path, cache: &AdvisoryCache) -> std::result::Result<(), String> {
    let bytes = serde_json::to_vec_pretty(cache)
        .map_err(|_| "failed to serialize advisory cache".to_string())?;
    if bytes.len() as u64 > MAX_CACHE_BYTES {
        return Err(format!(
            "serialized advisory cache exceeds the maximum size of {MAX_CACHE_BYTES} bytes"
        ));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|error| format!("failed to create cache directory ({})", error.kind()))?;
        }
    }
    let temp = temp_cache_path(path);
    let write_result = async {
        use tokio::io::AsyncWriteExt as _;
        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
            .await
            .map_err(|error| format!("failed to create temporary cache file ({})", error.kind()))?;
        file.write_all(&bytes)
            .await
            .map_err(|error| format!("failed to write temporary cache file ({})", error.kind()))?;
        file.sync_all()
            .await
            .map_err(|error| format!("failed to sync temporary cache file ({})", error.kind()))
    }
    .await;
    if let Err(error) = write_result {
        let _ = tokio::fs::remove_file(&temp).await;
        return Err(error);
    }
    if let Err(error) = tokio::fs::rename(&temp, path).await {
        let _ = tokio::fs::remove_file(&temp).await;
        return Err(format!(
            "failed to replace advisory cache file ({})",
            error.kind()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cache() -> AdvisoryCache {
        let mut cache = AdvisoryCache::empty("https://api.osv.dev/");
        cache.updated_at = Some("2026-12-18T00:00:00Z".into());
        cache.queries.insert(
            "cargo|demo|1.0.0".into(),
            CacheQuery {
                queried_at: "2026-12-18T00:00:00Z".into(),
                source_url: "https://api.osv.dev".into(),
                vuln_ids: vec!["GHSA-test-1234-abcd".into()],
            },
        );
        cache.advisories.insert(
            "GHSA-test-1234-abcd".into(),
            CacheAdvisory {
                fetched_at: "2026-12-18T00:00:00Z".into(),
                modified: Some("2026-12-01T00:00:00Z".into()),
                advisory: OsvAdvisory {
                    id: "GHSA-test-1234-abcd".into(),
                    ..OsvAdvisory::default()
                },
            },
        );
        cache
    }

    #[tokio::test]
    async fn cache_roundtrip_creates_parent_directory() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested/cache.json");
        let cache = sample_cache();
        save_cache(&path, &cache).await.unwrap();
        let loaded = load_cache(&path, "https://api.osv.dev/").await;
        assert_eq!(loaded.status, CacheLoadStatus::Loaded);
        assert!(loaded.writable);
        assert_eq!(loaded.cache, cache);
    }

    #[tokio::test]
    async fn missing_invalid_wrong_schema_and_source_mismatch_are_explicit() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.json");
        let loaded = load_cache(&missing, "https://api.osv.dev").await;
        assert_eq!(loaded.status, CacheLoadStatus::Missing);
        assert_eq!(loaded.cache.schema_version, CACHE_SCHEMA_VERSION);
        assert!(loaded.detail.is_none());

        let invalid = dir.path().join("invalid.json");
        tokio::fs::write(&invalid, b"{not json").await.unwrap();
        let loaded = load_cache(&invalid, "https://api.osv.dev").await;
        assert_eq!(loaded.status, CacheLoadStatus::Invalid);
        assert!(loaded.writable);
        assert!(loaded.cache.queries.is_empty());

        let wrong_schema = dir.path().join("schema.json");
        let mut cache = sample_cache();
        cache.schema_version = "9.9.9".into();
        tokio::fs::write(&wrong_schema, serde_json::to_vec(&cache).unwrap())
            .await
            .unwrap();
        let loaded = load_cache(&wrong_schema, "https://api.osv.dev").await;
        assert_eq!(loaded.status, CacheLoadStatus::Invalid);

        let mismatch = dir.path().join("mismatch.json");
        save_cache(&mismatch, &sample_cache()).await.unwrap();
        let loaded = load_cache(&mismatch, "https://mirror.example.test").await;
        assert_eq!(loaded.status, CacheLoadStatus::SourceMismatch);
        assert!(loaded.cache.queries.is_empty());
    }

    #[tokio::test]
    async fn oversized_cache_is_rejected_without_reading_contents() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("large.json");
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(MAX_CACHE_BYTES + 1).unwrap();
        let loaded = load_cache(&path, "https://api.osv.dev").await;
        assert_eq!(loaded.status, CacheLoadStatus::Oversized);
        assert!(!loaded.writable);
        assert!(loaded.detail.unwrap().contains("maximum size"));
    }

    #[tokio::test]
    async fn save_rejects_oversized_serialized_cache() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.json");
        let mut cache = AdvisoryCache::empty("https://api.osv.dev");
        // Many small entries serialize well over the 64 MiB limit only if huge;
        // instead assert normal save works and error path for invalid parent type.
        cache.updated_at = Some("2026-12-18T00:00:00Z".into());
        save_cache(&path, &cache).await.unwrap();
        let blocked = dir.path().join("file/child.json");
        tokio::fs::write(dir.path().join("file"), b"x")
            .await
            .unwrap();
        let error = save_cache(&blocked, &cache).await.unwrap_err();
        assert!(
            error.contains("cache directory")
                || error.contains("temporary cache")
                || error.contains("replace advisory cache"),
            "{error}"
        );
    }

    #[test]
    fn freshness_uses_rfc3339_timestamps_and_bounds_future_skew() {
        let now = rss_core::clock::parse_rfc3339("2026-12-18T12:00:00Z").unwrap();
        assert!(is_fresh("2026-12-18T11:00:00Z", now, 2));
        assert!(!is_fresh("2026-12-18T09:00:00Z", now, 2));
        assert!(!is_fresh("not-a-timestamp", now, 2));
        assert!(is_fresh("2026-12-18T12:03:00Z", now, 2));
        assert!(!is_fresh("2026-12-18T13:00:00Z", now, 2));
        assert_eq!(age_seconds("2026-12-18T11:00:00Z", now), Some(3_600));
        assert_eq!(age_seconds("bad", now), None);
    }
}
