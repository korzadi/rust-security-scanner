//! Network safety policy for passive web/API assessment.
//!
//! Every destination — the original target and every redirect hop — must pass
//! this policy before any connection is opened. The policy classifies resolved
//! addresses, blocks cloud metadata and non-routable ranges, and enforces the
//! configured scheme/port contract. Hostname allowlisting does not exist: the
//! decision is always made on resolved IP addresses.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use url::Url;

/// Scheme contract for all targets and redirect hops.
pub const ALLOWED_SCHEMES: [&str; 2] = ["http", "https"];

/// Cloud metadata endpoints that remain blocked even when private targets are
/// explicitly allowed for local labs. Block decisions for these addresses and
/// hostnames can never be overridden by configuration.
const METADATA_HOSTS: [&str; 2] = ["metadata.google.internal", "metadata.goog"];

/// A prohibited destination rejected by the policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prohibited {
    pub reason: &'static str,
}

impl std::fmt::Display for Prohibited {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.reason)
    }
}

/// Resolved destination that passed the policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetClass {
    /// Public internet address.
    Public,
    /// Private/loopback address permitted by `allow_private_targets`.
    PrivateAllowed,
}

/// Static network safety policy built from the effective configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkPolicy {
    allow_private_targets: bool,
    allowed_ports: BTreeSet<u16>,
}

impl NetworkPolicy {
    pub fn new(allow_private_targets: bool, allowed_ports: &[u16]) -> Self {
        Self {
            allow_private_targets,
            allowed_ports: allowed_ports.iter().copied().collect(),
        }
    }

    pub fn from_config(config: &rss_core::config::DastConfig) -> Self {
        Self::new(config.allow_private_targets, &config.allowed_ports)
    }

    pub fn allows_private_targets(&self) -> bool {
        self.allow_private_targets
    }

    /// Validate a target or redirect URL before any DNS resolution or I/O.
    ///
    /// Returns the effective port the engine will contact. Fragments are
    /// rejected (never sent on the wire), embedded credentials are rejected,
    /// and the explicit port must be part of the configured port contract.
    pub fn validate_url(&self, url: &Url) -> Result<u16, Prohibited> {
        if !ALLOWED_SCHEMES.contains(&url.scheme()) {
            return Err(Prohibited {
                reason: "only http and https targets are supported",
            });
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(Prohibited {
                reason: "target URLs must not contain embedded credentials",
            });
        }
        if url.fragment().is_some() {
            return Err(Prohibited {
                reason: "target URLs must not contain fragments",
            });
        }
        let Some(host) = url.host_str() else {
            return Err(Prohibited {
                reason: "target URL must include a hostname",
            });
        };
        if host.is_empty() {
            return Err(Prohibited {
                reason: "target URL must include a hostname",
            });
        }
        if let Some(blocked) = metadata_host_reason(host) {
            return Err(Prohibited { reason: blocked });
        }
        let port = effective_port(url);
        if !self.allowed_ports.contains(&port) {
            return Err(Prohibited {
                reason: "target port is not part of the configured dast.allowed_ports contract",
            });
        }
        Ok(port)
    }

    /// Classify one resolved address. Cloud metadata and non-routable ranges
    /// are always rejected; private and loopback ranges require
    /// `allow_private_targets`.
    pub fn classify_address(&self, ip: IpAddr) -> Result<TargetClass, Prohibited> {
        if let Some(reason) = metadata_ip_reason(ip) {
            return Err(Prohibited { reason });
        }
        match ip {
            IpAddr::V4(v4) => self.classify_ipv4(v4),
            IpAddr::V6(v6) => self.classify_ipv6(v6),
        }
    }

    fn classify_ipv4(&self, ip: Ipv4Addr) -> Result<TargetClass, Prohibited> {
        let [a, b, c] = [ip.octets()[0], ip.octets()[1], ip.octets()[2]];
        let private_reason = |reason| match self.allow_private_targets {
            true => Ok(TargetClass::PrivateAllowed),
            false => Err(Prohibited { reason }),
        };
        match (a, b, c) {
            (0, _, _) => Err(Prohibited {
                reason: "'this network' range 0.0.0.0/8 is not a valid target",
            }),
            (127, _, _) => {
                private_reason("loopback range 127.0.0.0/8 requires allow_private_targets")
            }
            (10, _, _) => private_reason("private range 10.0.0.0/8 requires allow_private_targets"),
            (172, 16..=31, _) => {
                private_reason("private range 172.16.0.0/12 requires allow_private_targets")
            }
            (192, 168, _) => {
                private_reason("private range 192.168.0.0/16 requires allow_private_targets")
            }
            (169, 254, _) => Err(Prohibited {
                reason:
                    "link-local range 169.254.0.0/16 (including cloud metadata) is always blocked",
            }),
            (100, 64..=127, _) => Err(Prohibited {
                reason: "shared address range 100.64.0.0/10 is always blocked",
            }),
            (192, 0, 0) => Err(Prohibited {
                reason: "IETF protocol assignment range 192.0.0.0/24 is always blocked",
            }),
            (192, 0, 2) => Err(Prohibited {
                reason: "documentation range 192.0.2.0/24 is always blocked",
            }),
            (198, 18, _) | (198, 19, _) => Err(Prohibited {
                reason: "benchmarking range 198.18.0.0/15 is always blocked",
            }),
            (198, 51, 100) => Err(Prohibited {
                reason: "documentation range 198.51.100.0/24 is always blocked",
            }),
            (203, 0, 113) => Err(Prohibited {
                reason: "documentation range 203.0.113.0/24 is always blocked",
            }),
            (224..=239, _, _) => Err(Prohibited {
                reason: "multicast range 224.0.0.0/4 is always blocked",
            }),
            (240..=255, _, _) => Err(Prohibited {
                reason: "reserved range 240.0.0.0/4 is always blocked",
            }),
            _ => Ok(TargetClass::Public),
        }
    }

    fn classify_ipv6(&self, ip: Ipv6Addr) -> Result<TargetClass, Prohibited> {
        let segments = ip.segments();
        let private_reason = |reason| match self.allow_private_targets {
            true => Ok(TargetClass::PrivateAllowed),
            false => Err(Prohibited { reason }),
        };
        if segments == [0, 0, 0, 0, 0, 0, 0, 0] {
            return Err(Prohibited {
                reason: "unspecified address :: is not a valid target",
            });
        }
        if segments == [0, 0, 0, 0, 0, 0, 0, 1] {
            return private_reason("loopback address ::1 requires allow_private_targets");
        }
        // IPv4-mapped addresses are evaluated under the IPv4 rules so
        // embedded private or metadata addresses cannot smuggle through.
        if segments[0..5] == [0, 0, 0, 0, 0] && segments[5] == 0xffff {
            let mapped = Ipv4Addr::new(
                (segments[6] >> 8) as u8,
                (segments[6] & 0xff) as u8,
                (segments[7] >> 8) as u8,
                (segments[7] & 0xff) as u8,
            );
            return self.classify_ipv4(mapped);
        }
        if segments[0..4] == [0, 0, 0, 0] {
            return Err(Prohibited {
                reason: "reserved IPv6 range ::/64 (including deprecated IPv4-compatible addresses) is always blocked",
            });
        }
        if segments[0] & 0xff00 == 0x0100 {
            return Err(Prohibited {
                reason: "discard-only range 100::/8 is always blocked",
            });
        }
        if segments[0] & 0xfe00 == 0xfc00 {
            if segments[0..2] == [0xfd00, 0x0ec2] {
                return Err(Prohibited {
                    reason: "cloud metadata range fd00:ec2::/32 is always blocked",
                });
            }
            return private_reason("unique-local range fc00::/7 requires allow_private_targets");
        }
        if segments[0] & 0xffc0 == 0xfe80 {
            return private_reason("link-local range fe80::/10 requires allow_private_targets");
        }
        if segments[0] & 0xff00 == 0xff00 {
            return Err(Prohibited {
                reason: "multicast range ff00::/8 is always blocked",
            });
        }
        if segments[0] == 0x2001 && segments[1] == 0x0db8 {
            return Err(Prohibited {
                reason: "documentation range 2001:db8::/32 is always blocked",
            });
        }
        Ok(TargetClass::Public)
    }

    /// Pick the first address that passes the policy from a resolved set.
    pub fn pick_allowed_address(
        &self,
        host: &str,
        addresses: &[IpAddr],
    ) -> Result<(IpAddr, TargetClass), Prohibited> {
        if let Some(reason) = metadata_host_reason(host) {
            return Err(Prohibited { reason });
        }
        let mut first_prohibited: Option<Prohibited> = None;
        for ip in addresses {
            match self.classify_address(*ip) {
                Ok(class) => return Ok((*ip, class)),
                Err(prohibited) => {
                    if first_prohibited.is_none() {
                        first_prohibited = Some(prohibited);
                    }
                }
            }
        }
        Err(first_prohibited.unwrap_or(Prohibited {
            reason: "host resolved to no addresses",
        }))
    }
}

fn metadata_host_reason(host: &str) -> Option<&'static str> {
    let normalized = host.trim_end_matches('.').to_ascii_lowercase();
    if METADATA_HOSTS.contains(&normalized.as_str()) {
        Some("cloud metadata hostnames are always blocked")
    } else {
        None
    }
}

fn metadata_ip_reason(ip: IpAddr) -> Option<&'static str> {
    const AWS_METADATA_V4: Ipv4Addr = Ipv4Addr::new(169, 254, 169, 254);
    const ALIBABA_METADATA_V4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 200);
    const AWS_METADATA_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x254);
    match ip {
        IpAddr::V4(v4) if v4 == AWS_METADATA_V4 || v4 == ALIBABA_METADATA_V4 => {
            Some("cloud metadata addresses are always blocked")
        }
        IpAddr::V6(v6) if v6 == AWS_METADATA_V6 => {
            Some("cloud metadata addresses are always blocked")
        }
        _ => None,
    }
}

/// Effective port for a URL: the explicit port or the scheme default.
pub fn effective_port(url: &Url) -> u16 {
    url.port_or_known_default().unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn policy(allow_private: bool) -> NetworkPolicy {
        NetworkPolicy::new(allow_private, &[80, 443, 8443])
    }

    fn addr(v4: [u8; 4]) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(v4))
    }

    fn addr6(v6: [u16; 8]) -> IpAddr {
        IpAddr::V6(Ipv6Addr::from(v6))
    }

    fn loopback_hosts() -> Vec<IpAddr> {
        vec![IpAddr::from(Ipv4Addr::LOCALHOST)]
    }

    #[test]
    fn public_addresses_are_allowed() {
        let p = policy(false);
        for ip in [
            addr([1, 1, 1, 1]),
            addr([8, 8, 8, 8]),
            addr([93, 184, 216, 34]),
            addr6([0x2606, 0x4700, 0, 0, 0, 0, 0, 0x4700]),
        ] {
            assert_eq!(
                p.classify_address(ip).unwrap(),
                TargetClass::Public,
                "{ip} should be public"
            );
        }
    }

    #[test]
    fn private_ranges_require_opt_in() {
        let p = policy(false);
        for ip in [
            addr([127, 0, 0, 1]),
            addr([10, 1, 2, 3]),
            addr([172, 16, 0, 1]),
            addr([172, 31, 255, 255]),
            addr([192, 168, 1, 1]),
            addr6([0, 0, 0, 0, 0, 0, 0, 1]),
            addr6([0xfd12, 0x3456, 0, 0, 0, 0, 0, 1]),
            addr6([0xfe80, 0, 0, 0, 0, 0, 0, 1]),
        ] {
            assert!(p.classify_address(ip).is_err(), "{ip} must be blocked");
        }

        let lab = policy(true);
        for ip in [
            addr([127, 0, 0, 1]),
            addr([10, 1, 2, 3]),
            addr([192, 168, 1, 1]),
            addr6([0, 0, 0, 0, 0, 0, 0, 1]),
            addr6([0xfd12, 0x3456, 0, 0, 0, 0, 0, 1]),
            addr6([0xfe80, 0, 0, 0, 0, 0, 0, 1]),
        ] {
            assert_eq!(
                lab.classify_address(ip).unwrap(),
                TargetClass::PrivateAllowed,
                "{ip} must be allowed with opt-in"
            );
        }
    }

    #[test]
    fn metadata_and_nonroutable_ranges_are_always_blocked() {
        // Even with private targets allowed, metadata stays blocked.
        let lab = policy(true);
        for ip in [
            addr([169, 254, 169, 254]),
            addr([169, 254, 1, 1]),
            addr([100, 100, 100, 200]),
            addr6([0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x254]),
        ] {
            let err = lab
                .classify_address(ip)
                .expect_err("metadata must always be blocked");
            assert!(err.reason.contains("metadata") || err.reason.contains("link-local"));
        }

        let p = policy(false);
        for ip in [
            addr([0, 0, 0, 0]),
            addr([0, 1, 2, 3]),
            addr([100, 64, 0, 1]),
            addr([100, 127, 255, 255]),
            addr([192, 0, 0, 1]),
            addr([192, 0, 2, 1]),
            addr([198, 18, 0, 1]),
            addr([198, 19, 255, 255]),
            addr([198, 51, 100, 7]),
            addr([203, 0, 113, 9]),
            addr([224, 0, 0, 1]),
            addr([239, 255, 255, 255]),
            addr([240, 0, 0, 1]),
            addr([255, 255, 255, 255]),
            addr6([0, 0, 0, 0, 0, 0, 0, 0]),
            addr6([0xff02, 0, 0, 0, 0, 0, 0, 1]),
            addr6([0x2001, 0x0db8, 0, 0, 0, 0, 0, 1]),
        ] {
            assert!(p.classify_address(ip).is_err(), "{ip} must be blocked");
        }
    }

    #[test]
    fn ipv4_mapped_ipv6_is_evaluated_under_ipv4_rules() {
        let p = policy(false);
        let mapped_private = addr6([0, 0, 0, 0, 0, 0xffff, 0x0a00, 0x0001]); // ::ffff:10.0.0.1
        assert!(p.classify_address(mapped_private).is_err());

        let mapped_metadata = addr6([0, 0, 0, 0, 0, 0xffff, 0xa9fe, 0xa9fe]); // ::ffff:169.254.169.254
        let lab = policy(true);
        let err = lab
            .classify_address(mapped_metadata)
            .expect_err("mapped metadata must stay blocked");
        assert!(err.reason.contains("metadata") || err.reason.contains("link-local"));

        let mapped_public = addr6([0, 0, 0, 0, 0, 0xffff, 0x0808, 0x0808]); // ::ffff:8.8.8.8
        assert_eq!(
            p.classify_address(mapped_public).unwrap(),
            TargetClass::Public
        );
    }

    #[test]
    fn reserved_low_ipv6_ranges_are_blocked() {
        let p = policy(true);
        // Discard-only 100::/64 and deprecated IPv4-compatible ::a.b.c.d.
        assert!(p
            .classify_address(addr6([0x0100, 0, 0, 0, 0, 0, 0, 1]))
            .is_err());
        assert!(p
            .classify_address(addr6([0, 0, 0, 0, 0, 0, 0x0808, 0x0808]))
            .is_err());
    }

    #[test]
    fn url_validation_enforces_scheme_port_and_credentials() {
        let p = policy(false);
        let ok = Url::parse("https://example.com/path?x=1").unwrap();
        assert_eq!(p.validate_url(&ok).unwrap(), 443);

        let ok_http = Url::parse("http://example.com").unwrap();
        assert_eq!(p.validate_url(&ok_http).unwrap(), 80);

        for bad in [
            "ftp://example.com",
            "file:///etc/passwd",
            "https://user:pass@example.com",
            "https://example.com:9999/",
            "http://example.com:22/",
            "https://metadata.google.internal/",
            "https://METADATA.google.internal./",
            "https://metadata.goog/",
            "https://example.com/#frag",
        ] {
            let url = Url::parse(bad).unwrap_or_else(|_| panic!("fixture should parse: {bad}"));
            p.validate_url(&url)
                .expect_err(&format!("{bad} must be rejected"));
        }
    }

    #[test]
    fn pick_allowed_address_prefers_public_and_reports_prohibition() {
        let p = policy(false);
        let (ip, class) = p
            .pick_allowed_address(
                "example.com",
                &[addr([10, 0, 0, 1]), addr([1, 1, 1, 1]), addr([8, 8, 8, 8])],
            )
            .unwrap();
        assert_eq!(ip, addr([1, 1, 1, 1]));
        assert_eq!(class, TargetClass::Public);

        let err = p
            .pick_allowed_address("example.com", &[addr([10, 0, 0, 1]), addr([127, 0, 0, 1])])
            .expect_err("private-only resolution must fail without opt-in");
        assert!(err.reason.contains("allow_private_targets"));

        let err = p
            .pick_allowed_address("metadata.google.internal", &[addr([1, 1, 1, 1])])
            .expect_err("metadata hostnames must fail even with public addresses");
        assert!(err.reason.contains("metadata"));

        let err = p
            .pick_allowed_address("example.com", &[])
            .expect_err("empty resolution must fail");
        assert!(err.reason.contains("no addresses"));

        p.pick_allowed_address("localhost", &loopback_hosts())
            .expect_err("loopback must fail without opt-in");
    }

    #[test]
    fn pick_allowed_address_permits_loopback_with_opt_in() {
        let lab = policy(true);
        let (ip, class) = lab
            .pick_allowed_address("localhost", &loopback_hosts())
            .unwrap();
        assert_eq!(ip, addr([127, 0, 0, 1]));
        assert_eq!(class, TargetClass::PrivateAllowed);
    }
}
