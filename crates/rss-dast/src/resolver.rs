//! Target resolution abstraction.
//!
//! The engine resolves every hostname through this trait so the network
//! policy always decides on resolved addresses and DNS rebinding can be
//! tested deterministically. The production resolver uses the system
//! resolver via Tokio's blocking-compatible lookup.

use std::collections::HashMap;
use std::net::IpAddr;

use async_trait::async_trait;

use rss_core::error::{Result, RssError};

/// Maximum addresses considered per resolution to bound memory work.
pub const MAX_RESOLVED_ADDRESSES: usize = 16;

/// Resolves a hostname to its candidate addresses.
#[async_trait]
pub trait TargetResolver: Send + Sync {
    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>>;
}

/// Resolver backed by the operating system resolver.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemResolver;

#[async_trait]
impl TargetResolver for SystemResolver {
    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>> {
        if host.is_empty() || host.len() > 253 {
            return Err(RssError::InvalidInput("invalid target hostname".into()));
        }
        // lookup_host expects host:port; port 0 is a placeholder that never
        // reaches a socket. The lookup result is validated and capped.
        let lookup = format!("{host}:0");
        let addresses = tokio::net::lookup_host(&lookup)
            .await
            .map_err(|err| RssError::Network(format!("DNS resolution failed: {err}")))?;
        let mut resolved: Vec<IpAddr> = Vec::new();
        for socket in addresses {
            let ip = socket.ip();
            if !resolved.contains(&ip) {
                resolved.push(ip);
            }
            if resolved.len() >= MAX_RESOLVED_ADDRESSES {
                break;
            }
        }
        if resolved.is_empty() {
            return Err(RssError::Network(
                "DNS resolution returned no addresses for the target host".into(),
            ));
        }
        Ok(resolved)
    }
}

/// Deterministic resolver for tests and offline evaluation. Does not touch
/// the network: unmapped hosts fail instead of resolving.
#[derive(Debug, Default)]
pub struct MockResolver {
    mappings: HashMap<String, Vec<IpAddr>>,
}

impl MockResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_mapping(mut self, host: &str, addresses: &[IpAddr]) -> Self {
        self.mappings.insert(
            host.trim_end_matches('.').to_ascii_lowercase(),
            addresses.to_vec(),
        );
        self
    }
}

#[async_trait]
impl TargetResolver for MockResolver {
    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>> {
        self.mappings
            .get(&host.trim_end_matches('.').to_ascii_lowercase())
            .cloned()
            .ok_or_else(|| RssError::Network(format!("no mock resolution for '{host}'")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[tokio::test]
    async fn system_resolver_resolves_localhost() {
        let resolved = SystemResolver.resolve("localhost").await.unwrap();
        assert!(!resolved.is_empty());
        assert!(resolved
            .iter()
            .any(|ip| *ip == IpAddr::from(Ipv4Addr::LOCALHOST)));
    }

    #[tokio::test]
    async fn system_resolver_rejects_invalid_hostnames() {
        assert!(SystemResolver.resolve("").await.is_err());
        assert!(SystemResolver.resolve(&"a".repeat(254)).await.is_err());
    }

    #[tokio::test]
    async fn mock_resolver_is_case_insensitive_and_fails_closed() {
        let ip = IpAddr::from(Ipv4Addr::new(1, 2, 3, 4));
        let resolver = MockResolver::new().with_mapping("Example.COM.", &[ip]);
        assert_eq!(resolver.resolve("example.com").await.unwrap(), vec![ip]);
        assert!(resolver.resolve("other.example.com").await.is_err());
    }
}
