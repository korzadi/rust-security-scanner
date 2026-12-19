//! Filesystem location helpers for local state and caches.

use std::path::PathBuf;

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn home_dir() -> Option<PathBuf> {
    env_path("HOME")
}

/// Directory for local persistent state (history database, agent config).
pub fn state_dir() -> PathBuf {
    if let Some(dir) = env_path("RSS_STATE_DIR") {
        return dir;
    }
    if let Some(dir) = env_path("XDG_STATE_HOME") {
        return dir.join("rss");
    }
    home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".local")
        .join("state")
        .join("rss")
}

/// Directory for local advisory and scan caches.
pub fn cache_dir() -> PathBuf {
    if let Some(dir) = env_path("RSS_CACHE_DIR") {
        return dir;
    }
    if let Some(dir) = env_path("XDG_CACHE_HOME") {
        return dir.join("rss");
    }
    home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".cache")
        .join("rss")
}

/// Default local SQLite history database path.
pub fn default_history_path() -> PathBuf {
    state_dir().join("history.db")
}

/// Default local advisory cache path.
pub fn default_advisory_cache_path() -> PathBuf {
    cache_dir().join("advisories.json")
}

/// Default agent configuration path.
pub fn default_agent_config_path() -> PathBuf {
    state_dir().join("agent.toml")
}
