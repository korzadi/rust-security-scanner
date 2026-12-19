//! UTC timestamp helpers with RFC 3339 output.

use time::{format_description::well_known::Rfc3339, OffsetDateTime};

/// Current UTC time formatted as RFC 3339 (e.g. `2026-12-18T00:00:00Z`).
pub fn now_rfc3339() -> String {
    format_rfc3339(OffsetDateTime::now_utc())
}

/// Format a UTC timestamp as RFC 3339.
pub fn format_rfc3339(timestamp: OffsetDateTime) -> String {
    timestamp
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

/// Parse an RFC 3339 timestamp.
pub fn parse_rfc3339(text: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(text, &Rfc3339).ok()
}

/// RFC 3339 timestamp `duration_seconds` in the future from now.
pub fn rfc3339_after(duration_seconds: i64) -> String {
    let target = OffsetDateTime::now_utc() + time::Duration::seconds(duration_seconds);
    format_rfc3339(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn now_is_parseable_rfc3339() {
        let now = now_rfc3339();
        assert!(
            parse_rfc3339(&now).is_some(),
            "timestamp {now} should parse"
        );
        assert!(now.ends_with('Z'));
    }

    #[test]
    fn future_timestamp_is_after_now() {
        let now = OffsetDateTime::now_utc();
        let future = parse_rfc3339(&rfc3339_after(60)).unwrap();
        assert!(future > now);
    }
}
