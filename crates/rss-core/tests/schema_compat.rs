use rss_core::model::{Finding, FindingCategory, FindingStatus, Severity};
use rss_core::version::SCHEMA_VERSION;

const FINDING_FIXTURE: &str = include_str!("../../../tests/fixtures/finding_v1.json");

#[test]
fn finding_v1_fixture_parses_and_roundtrips_stably() {
    let finding: Finding = serde_json::from_str(FINDING_FIXTURE).expect("fixture must parse");
    assert_eq!(finding.category, FindingCategory::Secret);
    assert_eq!(finding.severity, Severity::Critical);
    assert_eq!(finding.status, FindingStatus::New);
    assert_eq!(finding.rule_version, "1.0.0");
    assert_eq!(finding.engine_version, "0.1.0");
    assert_eq!(finding.location.display(), "config/example.env:3");

    let serialized = serde_json::to_string_pretty(&finding).unwrap();
    let reparsed: Finding = serde_json::from_str(&serialized).unwrap();
    assert_eq!(finding, reparsed);
    let fixture_value: serde_json::Value = serde_json::from_str(FINDING_FIXTURE).unwrap();
    let serialized_value: serde_json::Value = serde_json::from_str(&serialized).unwrap();
    assert_eq!(fixture_value, serialized_value);
}

#[test]
fn finding_fixture_has_all_required_contract_fields() {
    let value: serde_json::Value = serde_json::from_str(FINDING_FIXTURE).unwrap();
    let object = value.as_object().unwrap();
    for field in [
        "id",
        "rule_id",
        "category",
        "severity",
        "confidence",
        "title",
        "description",
        "location",
        "evidence",
        "remediation",
        "references",
        "status",
        "first_seen",
        "last_seen",
        "engine_version",
        "rule_version",
    ] {
        assert!(object.contains_key(field), "missing field {field}");
    }
    assert_eq!(SCHEMA_VERSION, "1.0.0");
    assert!(value["evidence"]["summary"]
        .as_str()
        .unwrap()
        .contains("[REDACTED:"));
}

#[test]
fn finding_rejects_invalid_enum_values() {
    let mut value: serde_json::Value = serde_json::from_str(FINDING_FIXTURE).unwrap();
    value["severity"] = serde_json::json!("catastrophic");
    assert!(serde_json::from_value::<Finding>(value).is_err());
}
