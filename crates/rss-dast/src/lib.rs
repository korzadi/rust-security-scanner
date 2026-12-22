//! Bounded passive web/API assessment engine for Rust Security Scanner (RSS).
//!
//! Performs authorized, non-destructive GET requests against a single URL
//! target with strict SSRF, DNS-rebinding, redirect, timeout, concurrency and
//! response-size protections. Checks cover transport, TLS certificate
//! validity, security headers, cookie attributes and redirect downgrades.
//! Response bodies are never stored and cookie values never appear in output.

pub mod checks;
pub mod client;
pub mod engine;
pub mod policy;
pub mod resolver;

pub use checks::{
    catalog, rule_catalog, CookieObservation, ObservedHop, ENGINE_NAME, RULE_VERSION,
};
pub use client::{
    BoundedHttpClient, FetchLimits, FetchedResponse, HttpClient, TlsInfo, MAX_COOKIE_HEADERS,
    MAX_HEADER_VALUE_CHARS, MAX_RESPONSE_HEADERS,
};
pub use engine::{DastEngine, DAST_LIMITATIONS, MAX_HOPS_HARD_CAP};
pub use policy::{NetworkPolicy, Prohibited, TargetClass, ALLOWED_SCHEMES};
pub use resolver::{MockResolver, SystemResolver, TargetResolver, MAX_RESOLVED_ADDRESSES};
