//! Minimal strict Semantic Versioning parsing and OSV SEMVER range evaluation.
//!
//! OSV SEMVER ranges describe affected intervals with `introduced`, `fixed`,
//! `last_affected` and `limit` events. This module intentionally implements a
//! small, deterministic subset sufficient for Cargo and npm advisories. Build
//! metadata is ignored for ordering and prerelease identifiers follow SemVer
//! 2.0.0 precedence.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;

/// Parsed semantic version (major.minor.patch with optional prerelease).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    prerelease: Vec<PrereleaseIdentifier>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PrereleaseIdentifier {
    Numeric(u64),
    Alpha(String),
}

impl SemVer {
    /// Parse a strict SemVer version. Build metadata is validated loosely and
    /// ignored for precedence. The special OSV boundary version `"0"` is
    /// accepted as `0.0.0` so `introduced: "0"` ranges can be evaluated.
    pub fn parse(input: &str) -> Option<Self> {
        let input = input.trim();
        if input.is_empty() || input.len() > 128 {
            return None;
        }
        if input == "0" {
            return Some(Self {
                major: 0,
                minor: 0,
                patch: 0,
                prerelease: Vec::new(),
            });
        }
        let without_build = match input.split_once('+') {
            Some((left, build)) => {
                if build.is_empty()
                    || !build
                        .split('.')
                        .all(|part| !part.is_empty() && valid_identifier(part))
                {
                    return None;
                }
                left
            }
            None => input,
        };
        let (core, prerelease_raw) = match without_build.split_once('-') {
            Some((core, pre)) => {
                if pre.is_empty() {
                    return None;
                }
                (core, Some(pre))
            }
            None => (without_build, None),
        };
        let mut parts = core.split('.');
        let major = parse_core_number(parts.next()?)?;
        let minor = parse_core_number(parts.next()?)?;
        let patch = parse_core_number(parts.next()?)?;
        if parts.next().is_some() {
            return None;
        }
        let mut prerelease = Vec::new();
        if let Some(pre) = prerelease_raw {
            for identifier in pre.split('.') {
                if identifier.is_empty() || !valid_identifier(identifier) {
                    return None;
                }
                if identifier.chars().all(|c| c.is_ascii_digit()) {
                    if identifier.len() > 1 && identifier.starts_with('0') {
                        return None;
                    }
                    prerelease.push(PrereleaseIdentifier::Numeric(identifier.parse().ok()?));
                } else {
                    prerelease.push(PrereleaseIdentifier::Alpha(identifier.to_string()));
                }
            }
        }
        Some(Self {
            major,
            minor,
            patch,
            prerelease,
        })
    }
}

fn parse_core_number(value: &str) -> Option<u64> {
    if value.is_empty() || !value.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if value.len() > 1 && value.starts_with('0') {
        return None;
    }
    value.parse().ok()
}

fn valid_identifier(value: &str) -> bool {
    value.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if !self.prerelease.is_empty() {
            f.write_str("-")?;
            for (index, identifier) in self.prerelease.iter().enumerate() {
                if index > 0 {
                    f.write_str(".")?;
                }
                match identifier {
                    PrereleaseIdentifier::Numeric(number) => write!(f, "{number}")?,
                    PrereleaseIdentifier::Alpha(text) => f.write_str(text)?,
                }
            }
        }
        Ok(())
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch))
            .then_with(|| compare_prerelease(&self.prerelease, &other.prerelease))
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn compare_prerelease(left: &[PrereleaseIdentifier], right: &[PrereleaseIdentifier]) -> Ordering {
    match (left.is_empty(), right.is_empty()) {
        (true, true) => return Ordering::Equal,
        (true, false) => return Ordering::Greater,
        (false, true) => return Ordering::Less,
        (false, false) => {}
    }
    for (l, r) in left.iter().zip(right.iter()) {
        let order = match (l, r) {
            (PrereleaseIdentifier::Numeric(a), PrereleaseIdentifier::Numeric(b)) => a.cmp(b),
            (PrereleaseIdentifier::Numeric(_), PrereleaseIdentifier::Alpha(_)) => Ordering::Less,
            (PrereleaseIdentifier::Alpha(_), PrereleaseIdentifier::Numeric(_)) => Ordering::Greater,
            (PrereleaseIdentifier::Alpha(a), PrereleaseIdentifier::Alpha(b)) => a.cmp(b),
        };
        if order != Ordering::Equal {
            return order;
        }
    }
    left.len().cmp(&right.len())
}

/// One OSV SEMVER range boundary event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RangeEvent {
    Introduced(SemVer),
    Fixed(SemVer),
    LastAffected(SemVer),
    Limit(SemVer),
}

impl RangeEvent {
    fn version(&self) -> &SemVer {
        match self {
            Self::Introduced(v) | Self::Fixed(v) | Self::LastAffected(v) | Self::Limit(v) => v,
        }
    }

    fn rank(&self) -> u8 {
        match self {
            Self::Introduced(_) => 0,
            Self::Fixed(_) => 1,
            Self::LastAffected(_) => 2,
            Self::Limit(_) => 3,
        }
    }
}

/// Inclusive/exclusive upper bound of an affected interval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntervalEnd {
    Fixed(SemVer),
    LastAffected(SemVer),
    Limit(SemVer),
}

/// One affected version interval built from OSV events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AffectedInterval {
    pub start: SemVer,
    pub end: Option<IntervalEnd>,
}

impl AffectedInterval {
    pub fn contains(&self, version: &SemVer) -> bool {
        if version < &self.start {
            return false;
        }
        match &self.end {
            None => true,
            Some(IntervalEnd::Fixed(end)) | Some(IntervalEnd::Limit(end)) => version < end,
            Some(IntervalEnd::LastAffected(end)) => version <= end,
        }
    }

    /// Human-readable range expression, e.g. `>= 1.0.0, < 1.2.4`.
    pub fn describe(&self) -> String {
        let mut text = format!(">= {}", self.start);
        match &self.end {
            None => {}
            Some(IntervalEnd::Fixed(end)) | Some(IntervalEnd::Limit(end)) => {
                text.push_str(&format!(", < {end}"));
            }
            Some(IntervalEnd::LastAffected(end)) => {
                text.push_str(&format!(", <= {end}"));
            }
        }
        text
    }
}

/// Parse OSV event objects (`{"introduced": "1.0.0"}`, etc.) into sorted
/// boundary events. Malformed or unknown events are ignored; if no events
/// produce a valid interval the range does not match anything.
pub fn parse_range_events(events: &[BTreeMap<String, String>]) -> Vec<RangeEvent> {
    let mut parsed = Vec::new();
    for event in events {
        for (kind, value) in event {
            let Some(version) = SemVer::parse(value) else {
                continue;
            };
            match kind.as_str() {
                "introduced" => parsed.push(RangeEvent::Introduced(version)),
                "fixed" => parsed.push(RangeEvent::Fixed(version)),
                "last_affected" => parsed.push(RangeEvent::LastAffected(version)),
                "limit" => parsed.push(RangeEvent::Limit(version)),
                _ => {}
            }
        }
    }
    parsed.sort_by(|left, right| {
        left.version()
            .cmp(right.version())
            .then_with(|| left.rank().cmp(&right.rank()))
    });
    parsed
}

/// Build affected intervals from a sorted or unsorted event list.
pub fn range_intervals(events: &[BTreeMap<String, String>]) -> Vec<AffectedInterval> {
    let events = parse_range_events(events);
    let mut intervals = Vec::new();
    let mut start: Option<SemVer> = None;
    for event in events {
        match event {
            RangeEvent::Introduced(version) => {
                if start.is_none() {
                    start = Some(version);
                }
            }
            RangeEvent::Fixed(version) => {
                if let Some(begin) = start.take() {
                    if begin < version {
                        intervals.push(AffectedInterval {
                            start: begin,
                            end: Some(IntervalEnd::Fixed(version)),
                        });
                    }
                }
            }
            RangeEvent::LastAffected(version) => {
                if let Some(begin) = start.take() {
                    if begin <= version {
                        intervals.push(AffectedInterval {
                            start: begin,
                            end: Some(IntervalEnd::LastAffected(version)),
                        });
                    }
                }
            }
            RangeEvent::Limit(version) => {
                if let Some(begin) = start.take() {
                    if begin < version {
                        intervals.push(AffectedInterval {
                            start: begin,
                            end: Some(IntervalEnd::Limit(version)),
                        });
                    }
                }
            }
        }
    }
    if let Some(begin) = start {
        intervals.push(AffectedInterval {
            start: begin,
            end: None,
        });
    }
    intervals
}

/// Evaluate whether an installed version is inside any interval from events.
pub fn version_in_events(version: &SemVer, events: &[BTreeMap<String, String>]) -> bool {
    range_intervals(events)
        .iter()
        .any(|interval| interval.contains(version))
}

/// Render the affected intervals as a compact textual range description.
pub fn describe_range(events: &[BTreeMap<String, String>]) -> String {
    let intervals = range_intervals(events);
    if intervals.is_empty() {
        return "unparseable SEMVER range".to_string();
    }
    intervals
        .iter()
        .map(AffectedInterval::describe)
        .collect::<Vec<_>>()
        .join(" | ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn semver(input: &str) -> SemVer {
        SemVer::parse(input).unwrap_or_else(|| panic!("expected valid semver: {input}"))
    }

    fn events(value: serde_json::Value) -> Vec<BTreeMap<String, String>> {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn semver_ordering_handles_prerelease_and_build_metadata() {
        assert!(semver("1.0.0-alpha") < semver("1.0.0-alpha.1"));
        assert!(semver("1.0.0-alpha.1") < semver("1.0.0-alpha.beta"));
        assert!(semver("1.0.0-alpha.beta") < semver("1.0.0-beta"));
        assert!(semver("1.0.0-beta.2") < semver("1.0.0-beta.11"));
        assert!(semver("1.0.0-beta.11") < semver("1.0.0-rc.1"));
        assert!(semver("1.0.0-rc.1") < semver("1.0.0"));
        assert_eq!(semver("1.2.3+build.1"), semver("1.2.3+build.2"));
        assert_eq!(semver("0"), semver("0.0.0"));
        for invalid in [
            "", "1", "1.2", "01.2.3", "1.02.3", "1.2.x", "1.2.3-", "1.2.3-01", "1.2.3+", "v1.2.3",
        ] {
            assert!(SemVer::parse(invalid).is_none(), "{invalid}");
        }
    }

    #[test]
    fn ranges_evaluate_introduced_and_fixed() {
        let range = events(serde_json::json!([
            {"introduced": "1.0.0"},
            {"fixed": "1.2.4"}
        ]));
        assert!(version_in_events(&semver("1.0.0"), &range));
        assert!(version_in_events(&semver("1.2.3"), &range));
        assert!(!version_in_events(&semver("0.9.9"), &range));
        assert!(!version_in_events(&semver("1.2.4"), &range));
        assert_eq!(describe_range(&range), ">= 1.0.0, < 1.2.4");
    }

    #[test]
    fn ranges_evaluate_zero_introduced_open_end_and_limit() {
        let open = events(serde_json::json!([{"introduced": "0"}]));
        assert!(version_in_events(&semver("0.0.1"), &open));
        assert!(version_in_events(&semver("99.0.0"), &open));
        assert_eq!(describe_range(&open), ">= 0.0.0");

        let last_affected = events(serde_json::json!([
            {"introduced": "2.0.0"},
            {"last_affected": "2.3.0"}
        ]));
        assert!(version_in_events(&semver("2.3.0"), &last_affected));
        assert!(!version_in_events(&semver("2.3.1"), &last_affected));
        assert_eq!(describe_range(&last_affected), ">= 2.0.0, <= 2.3.0");

        let limit = events(serde_json::json!([
            {"introduced": "1.0.0"},
            {"limit": "2.0.0"}
        ]));
        assert!(version_in_events(&semver("1.9.9"), &limit));
        assert!(!version_in_events(&semver("2.0.0"), &limit));
        assert_eq!(describe_range(&limit), ">= 1.0.0, < 2.0.0");
    }

    #[test]
    fn multiple_intervals_and_invalid_ranges_are_handled() {
        let multiple = events(serde_json::json!([
            {"introduced": "1.0.0"},
            {"fixed": "1.1.0"},
            {"introduced": "1.5.0"},
            {"fixed": "1.6.0"}
        ]));
        assert!(version_in_events(&semver("1.0.5"), &multiple));
        assert!(!version_in_events(&semver("1.2.0"), &multiple));
        assert!(version_in_events(&semver("1.5.1"), &multiple));
        assert!(!version_in_events(&semver("1.6.0"), &multiple));
        assert_eq!(
            describe_range(&multiple),
            ">= 1.0.0, < 1.1.0 | >= 1.5.0, < 1.6.0"
        );

        let invalid = events(serde_json::json!([
            {"introduced": "not-a-version"},
            {"fixed": "also-bad"}
        ]));
        assert!(!version_in_events(&semver("1.0.0"), &invalid));
        assert_eq!(describe_range(&invalid), "unparseable SEMVER range");

        // Introduced at the same version as fixed yields an empty interval.
        let empty = events(serde_json::json!([
            {"fixed": "2.0.0"},
            {"introduced": "2.0.0"}
        ]));
        assert!(range_intervals(&empty).is_empty());
    }
}
