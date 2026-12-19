//! Safe Cargo and npm manifest/lockfile parsing and dependency inventory.
//!
//! Repository content is untrusted input. Parsers use bounded, non-executing
//! TOML/JSON deserialization, validate package names and versions, enforce
//! package limits, and emit explicit diagnostics for malformed, unsupported,
//! unresolved or non-registry dependencies.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use rss_core::error::Result;
use rss_core::model::{Dependency, Diagnostic};
use rss_core::repository::{DiscoveredFileKind, RepositorySnapshot, SourceFile};

use crate::rules::ENGINE_NAME;

/// Supported package ecosystems in this release.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ecosystem {
    Cargo,
    Npm,
}

impl Ecosystem {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cargo => "cargo",
            Self::Npm => "npm",
        }
    }

    /// OSV ecosystem identifier.
    pub const fn osv_name(self) -> &'static str {
        match self {
            Self::Cargo => "crates.io",
            Self::Npm => "npm",
        }
    }
}

/// Maximum inventory packages admitted per scan.
pub const MAX_INVENTORY_PACKAGES: usize = 20_000;
/// Maximum npm v1 nested dependency depth accepted.
pub const MAX_NPM_NESTING_DEPTH: usize = 64;
/// Maximum SCA engine diagnostics retained per scan.
pub const MAX_SCA_DIAGNOSTICS: usize = 500;

/// One inventoried dependency with provenance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryPackage {
    pub ecosystem: Ecosystem,
    pub name: String,
    pub version: String,
    pub direct: bool,
    /// True when `version` is an exact installed version from a lockfile.
    pub resolved: bool,
    /// True when this package can be matched against registry advisories.
    pub advisory_queryable: bool,
    /// Lockfile path for resolved packages, manifest path otherwise.
    pub source_path: String,
    /// License metadata as recorded by the source lockfile, when available.
    pub license: Option<String>,
    pub advisory_ids: Vec<String>,
}

impl InventoryPackage {
    /// Cache/query key; package names are validated to exclude `|`.
    pub fn query_key(&self) -> String {
        format!("{}|{}|{}", self.ecosystem.as_str(), self.name, self.version)
    }

    pub fn to_dependency(&self) -> Dependency {
        Dependency {
            ecosystem: self.ecosystem.as_str().to_string(),
            name: self.name.clone(),
            version: self.version.clone(),
            direct: self.direct,
            license: self.license.clone(),
            manifest_path: Some(self.source_path.clone()),
            advisory_ids: self.advisory_ids.clone(),
        }
    }
}

/// Deterministic dependency inventory plus explicit coverage diagnostics.
#[derive(Debug, Clone, Default)]
pub struct Inventory {
    pub packages: Vec<InventoryPackage>,
    pub diagnostics: Vec<Diagnostic>,
    pub manifests_parsed: usize,
    pub lockfiles_parsed: usize,
    pub unsupported_files: usize,
    pub unresolved_packages: usize,
    pub non_registry_packages: usize,
    pub local_packages_skipped: usize,
    pub parse_errors: usize,
    pub suppressed_diagnostics: usize,
    pub truncated: bool,
}

impl Inventory {
    pub fn queryable_count(&self) -> usize {
        self.packages
            .iter()
            .filter(|p| p.advisory_queryable)
            .count()
    }

    pub fn dependencies(&self) -> Vec<Dependency> {
        self.packages
            .iter()
            .map(InventoryPackage::to_dependency)
            .collect()
    }
}

struct Builder<'a> {
    inventory: Inventory,
    check: &'a mut dyn FnMut() -> Result<()>,
    limit_reported: bool,
}

impl<'a> Builder<'a> {
    fn new(check: &'a mut dyn FnMut() -> Result<()>) -> Self {
        Self {
            inventory: Inventory::default(),
            check,
            limit_reported: false,
        }
    }

    fn checkpoint(&mut self) -> Result<()> {
        (self.check)()
    }

    fn push_diagnostic(&mut self, diagnostic: Diagnostic) {
        if self.inventory.diagnostics.len() < MAX_SCA_DIAGNOSTICS {
            self.inventory.diagnostics.push(diagnostic);
        } else {
            self.inventory.suppressed_diagnostics += 1;
        }
    }

    fn warning(&mut self, code: &'static str, message: String, context: Option<&str>) {
        let mut diagnostic = Diagnostic::warning(code, message).with_engine(ENGINE_NAME);
        if let Some(context) = context {
            diagnostic = diagnostic.with_context(context);
        }
        self.push_diagnostic(diagnostic);
    }

    fn info(&mut self, code: &'static str, message: String, context: Option<&str>) {
        let mut diagnostic = Diagnostic::info(code, message).with_engine(ENGINE_NAME);
        if let Some(context) = context {
            diagnostic = diagnostic.with_context(context);
        }
        self.push_diagnostic(diagnostic);
    }

    fn error(&mut self, code: &'static str, message: String, context: Option<&str>) {
        self.inventory.parse_errors += 1;
        let mut diagnostic = Diagnostic::error(code, message).with_engine(ENGINE_NAME);
        if let Some(context) = context {
            diagnostic = diagnostic.with_context(context);
        }
        self.push_diagnostic(diagnostic);
    }

    fn add_package(&mut self, package: InventoryPackage) -> Result<bool> {
        self.checkpoint()?;
        if self.inventory.packages.len() >= MAX_INVENTORY_PACKAGES {
            self.inventory.truncated = true;
            if !self.limit_reported {
                self.limit_reported = true;
                self.error(
                    "sca.inventory_limit_reached",
                    format!(
                        "dependency inventory reached the maximum of {MAX_INVENTORY_PACKAGES} packages; remaining dependencies were not analyzed"
                    ),
                    None,
                );
            }
            return Ok(false);
        }
        self.inventory.packages.push(package);
        Ok(true)
    }
}

fn parent_dir(path: &str) -> &str {
    path.rsplit_once('/').map(|(dir, _)| dir).unwrap_or("")
}

fn dir_is_ancestor_or_same(ancestor: &str, directory: &str) -> bool {
    ancestor.is_empty()
        || directory == ancestor
        || directory
            .strip_prefix(ancestor)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Validate a Cargo package name.
pub fn valid_cargo_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// Validate an npm package name (including scoped `@scope/name`).
pub fn valid_npm_name(name: &str) -> bool {
    if name.is_empty()
        || name.len() > 214
        || name.contains('\\')
        || name.contains('|')
        || name.contains("//")
        || name.starts_with('/')
        || name.ends_with('/')
    {
        return false;
    }
    let mut segments = name.split('/');
    let first = segments.next().unwrap_or("");
    if let Some(second) = segments.next() {
        if segments.next().is_some() || !first.starts_with('@') || first.len() <= 1 {
            return false;
        }
        if !valid_npm_component(&first[1..]) || !valid_npm_component(second) {
            return false;
        }
    } else if !valid_npm_component(first) {
        return false;
    }
    true
}

fn valid_npm_component(component: &str) -> bool {
    !component.is_empty()
        && component.len() <= 214
        && component != "."
        && component != ".."
        && !component.starts_with('.')
        && component
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn valid_installed_version(version: &str) -> bool {
    let trimmed = version.trim();
    !trimmed.is_empty()
        && trimmed == version
        && trimmed.len() <= 128
        && trimmed
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'|')
}

fn valid_requirement(requirement: &str) -> bool {
    let trimmed = requirement.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 128
        && trimmed.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}

fn is_cargo_registry_source(source: &str) -> bool {
    let normalized = source.trim().trim_end_matches('/');
    normalized == "registry+https://github.com/rust-lang/crates.io-index"
        || normalized == "sparse+https://index.crates.io"
}

fn is_non_registry_npm_source(resolved: &str) -> bool {
    let lower = resolved.trim().to_ascii_lowercase();
    lower.starts_with("git+")
        || lower.starts_with("git://")
        || lower.starts_with("file:")
        || lower.starts_with("link:")
        || lower.starts_with("workspace:")
}

fn select_lockfiles<'a>(
    snapshot: &'a RepositorySnapshot,
    ecosystem: Ecosystem,
    builder: &mut Builder,
) -> Vec<&'a SourceFile> {
    let ecosystem_name = ecosystem.as_str();
    let mut candidates: Vec<&SourceFile> = snapshot
        .files
        .iter()
        .filter(|file| {
            file.kind == DiscoveredFileKind::Lockfile
                && file.ecosystem.as_deref() == Some(ecosystem_name)
        })
        .collect();
    candidates.sort_by(|left, right| left.relative_path.cmp(&right.relative_path));

    let mut selected: Vec<&SourceFile> = Vec::new();
    let mut by_dir: BTreeMap<&str, &SourceFile> = BTreeMap::new();
    for candidate in candidates {
        let dir = parent_dir(&candidate.relative_path);
        if let Some(existing) = by_dir.get(dir) {
            builder.warning(
                "sca.duplicate_lockfile",
                format!(
                    "lockfile '{}' was ignored because '{}' takes precedence in the same directory",
                    candidate.relative_path, existing.relative_path
                ),
                Some(&candidate.relative_path),
            );
            continue;
        }
        by_dir.insert(dir, candidate);
        selected.push(candidate);
    }
    selected.sort_by(|left, right| left.relative_path.cmp(&right.relative_path));
    selected
}

fn nearest_lockfile_index(manifest_path: &str, lockfiles: &[&SourceFile]) -> Option<usize> {
    let manifest_dir = parent_dir(manifest_path);
    lockfiles
        .iter()
        .enumerate()
        .filter(|(_, lockfile)| {
            dir_is_ancestor_or_same(parent_dir(&lockfile.relative_path), manifest_dir)
        })
        .max_by_key(|(_, lockfile)| parent_dir(&lockfile.relative_path).len())
        .map(|(index, _)| index)
}

fn parse_manifest(
    builder: &mut Builder,
    ecosystem: Ecosystem,
    file: &SourceFile,
) -> Result<Option<BTreeMap<String, String>>> {
    match ecosystem {
        Ecosystem::Cargo => parse_cargo_manifest(builder, file),
        Ecosystem::Npm => parse_npm_manifest(builder, file),
    }
}

fn parse_cargo_manifest(
    builder: &mut Builder,
    file: &SourceFile,
) -> Result<Option<BTreeMap<String, String>>> {
    builder.checkpoint()?;
    let value: toml::Value = match toml::from_str(&file.content) {
        Ok(value) => value,
        Err(_) => {
            builder.error(
                "sca.manifest_parse_error",
                "malformed TOML manifest; dependency declarations were not analyzed".to_string(),
                Some(&file.relative_path),
            );
            return Ok(None);
        }
    };
    let Some(root) = value.as_table() else {
        builder.error(
            "sca.manifest_parse_error",
            "TOML manifest root is not a table".to_string(),
            Some(&file.relative_path),
        );
        return Ok(None);
    };

    let mut dependencies = BTreeMap::new();
    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(table) = root.get(section).and_then(toml::Value::as_table) {
            collect_cargo_dependencies(builder, table, file, &mut dependencies)?;
        } else if root.get(section).is_some() {
            builder.warning(
                "sca.manifest_invalid_entry",
                format!("manifest section '{section}' is not a table; section skipped"),
                Some(&file.relative_path),
            );
        }
    }
    if let Some(targets) = root.get("target").and_then(toml::Value::as_table) {
        let mut target_names: Vec<&String> = targets.keys().collect();
        target_names.sort();
        for target_name in target_names {
            let Some(target_table) = targets[target_name].as_table() else {
                continue;
            };
            for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
                if let Some(table) = target_table.get(section).and_then(toml::Value::as_table) {
                    collect_cargo_dependencies(builder, table, file, &mut dependencies)?;
                }
            }
        }
    }
    builder.inventory.manifests_parsed += 1;
    Ok(Some(dependencies))
}

fn collect_cargo_dependencies(
    builder: &mut Builder,
    table: &toml::value::Table,
    file: &SourceFile,
    output: &mut BTreeMap<String, String>,
) -> Result<()> {
    let mut entries: Vec<(&String, &toml::Value)> = table.iter().collect();
    entries.sort_by(|left, right| left.0.cmp(right.0));
    for (key, value) in entries {
        builder.checkpoint()?;
        let (actual_name, requirement) = match value {
            toml::Value::String(requirement) => (key.as_str(), requirement.as_str()),
            toml::Value::Table(table) => {
                let actual_name = match table.get("package") {
                    Some(value) => match value.as_str() {
                        Some(name) => name,
                        None => {
                            builder.warning(
                                "sca.manifest_invalid_entry",
                                "invalid Cargo dependency package override; entry skipped".into(),
                                Some(&file.relative_path),
                            );
                            continue;
                        }
                    },
                    None => key.as_str(),
                };
                let requirement = match table.get("version") {
                    Some(value) => match value.as_str() {
                        Some(requirement) => requirement,
                        None => {
                            builder.warning(
                                "sca.manifest_invalid_entry",
                                "invalid Cargo dependency version; entry skipped".into(),
                                Some(&file.relative_path),
                            );
                            continue;
                        }
                    },
                    None => {
                        if table.get("workspace").and_then(toml::Value::as_bool) == Some(true) {
                            "workspace"
                        } else {
                            "*"
                        }
                    }
                };
                (actual_name, requirement)
            }
            _ => {
                builder.warning(
                    "sca.manifest_invalid_entry",
                    "unsupported Cargo dependency declaration; entry skipped".into(),
                    Some(&file.relative_path),
                );
                continue;
            }
        };
        if !valid_cargo_name(actual_name) || !valid_requirement(requirement) {
            builder.warning(
                "sca.manifest_invalid_entry",
                "invalid Cargo dependency name or version requirement; entry skipped".into(),
                Some(&file.relative_path),
            );
            continue;
        }
        output
            .entry(actual_name.to_string())
            .or_insert_with(|| requirement.trim().to_string());
    }
    Ok(())
}

fn parse_npm_manifest(
    builder: &mut Builder,
    file: &SourceFile,
) -> Result<Option<BTreeMap<String, String>>> {
    builder.checkpoint()?;
    let value: Value = match serde_json::from_str(&file.content) {
        Ok(value) => value,
        Err(error) => {
            builder.error(
                "sca.manifest_parse_error",
                format!(
                    "malformed JSON manifest at line {}, column {}; dependency declarations were not analyzed",
                    error.line(),
                    error.column()
                ),
                Some(&file.relative_path),
            );
            return Ok(None);
        }
    };
    let Some(root) = value.as_object() else {
        builder.error(
            "sca.manifest_parse_error",
            "JSON manifest root is not an object".to_string(),
            Some(&file.relative_path),
        );
        return Ok(None);
    };

    let mut dependencies = BTreeMap::new();
    for section in ["dependencies", "devDependencies", "optionalDependencies"] {
        match root.get(section) {
            None => {}
            Some(Value::Object(map)) => {
                let mut names: Vec<&String> = map.keys().collect();
                names.sort();
                for name in names {
                    builder.checkpoint()?;
                    let Some(requirement) = map[name].as_str() else {
                        builder.warning(
                            "sca.manifest_invalid_entry",
                            "npm dependency version requirement is not a string; entry skipped"
                                .into(),
                            Some(&file.relative_path),
                        );
                        continue;
                    };
                    if !valid_npm_name(name) || !valid_requirement(requirement) {
                        builder.warning(
                            "sca.manifest_invalid_entry",
                            "invalid npm dependency name or version requirement; entry skipped"
                                .into(),
                            Some(&file.relative_path),
                        );
                        continue;
                    }
                    dependencies
                        .entry(name.clone())
                        .or_insert_with(|| requirement.trim().to_string());
                }
            }
            Some(_) => {
                builder.warning(
                    "sca.manifest_invalid_entry",
                    format!("manifest section '{section}' is not an object; section skipped"),
                    Some(&file.relative_path),
                );
            }
        }
    }
    builder.inventory.manifests_parsed += 1;
    Ok(Some(dependencies))
}

fn parse_cargo_lock(
    builder: &mut Builder,
    file: &SourceFile,
    direct_set: &BTreeSet<String>,
) -> Result<()> {
    builder.checkpoint()?;
    let value: toml::Value = match toml::from_str(&file.content) {
        Ok(value) => value,
        Err(_) => {
            builder.error(
                "sca.lockfile_parse_error",
                "malformed TOML lockfile; dependencies were not analyzed from this file".into(),
                Some(&file.relative_path),
            );
            return Ok(());
        }
    };
    let Some(root) = value.as_table() else {
        builder.error(
            "sca.lockfile_parse_error",
            "TOML lockfile root is not a table".into(),
            Some(&file.relative_path),
        );
        return Ok(());
    };
    let packages = match root.get("package") {
        None => Vec::new(),
        Some(toml::Value::Array(items)) => {
            let mut tables = Vec::with_capacity(items.len());
            for item in items {
                match item.as_table() {
                    Some(table) => tables.push(table),
                    None => {
                        builder.error(
                            "sca.lockfile_parse_error",
                            "TOML lockfile package entry is not a table".into(),
                            Some(&file.relative_path),
                        );
                        return Ok(());
                    }
                }
            }
            tables
        }
        Some(_) => {
            builder.error(
                "sca.lockfile_parse_error",
                "TOML lockfile package field is not an array".into(),
                Some(&file.relative_path),
            );
            return Ok(());
        }
    };
    builder.inventory.lockfiles_parsed += 1;

    let mut packages = packages;
    packages.sort_by(|left, right| {
        let left_name = left.get("name").and_then(toml::Value::as_str).unwrap_or("");
        let right_name = right
            .get("name")
            .and_then(toml::Value::as_str)
            .unwrap_or("");
        let left_version = left
            .get("version")
            .and_then(toml::Value::as_str)
            .unwrap_or("");
        let right_version = right
            .get("version")
            .and_then(toml::Value::as_str)
            .unwrap_or("");
        (left_name, left_version).cmp(&(right_name, right_version))
    });

    for table in packages {
        builder.checkpoint()?;
        let Some(name) = table.get("name").and_then(toml::Value::as_str) else {
            builder.error(
                "sca.lockfile_invalid_entry",
                "Cargo lockfile package entry is missing a valid name; entry skipped".into(),
                Some(&file.relative_path),
            );
            continue;
        };
        let Some(version) = table.get("version").and_then(toml::Value::as_str) else {
            builder.error(
                "sca.lockfile_invalid_entry",
                "Cargo lockfile package entry is missing a valid version; entry skipped".into(),
                Some(&file.relative_path),
            );
            continue;
        };
        if !valid_cargo_name(name) || !valid_installed_version(version) {
            builder.error(
                "sca.lockfile_invalid_entry",
                "Cargo lockfile package entry has an invalid name or version; entry skipped".into(),
                Some(&file.relative_path),
            );
            continue;
        }
        let source = match table.get("source") {
            None => {
                builder.inventory.local_packages_skipped += 1;
                continue;
            }
            Some(toml::Value::String(source)) if !source.trim().is_empty() => source.as_str(),
            Some(_) => {
                builder.error(
                    "sca.lockfile_invalid_entry",
                    "Cargo lockfile package entry has an invalid source field; entry skipped"
                        .into(),
                    Some(&file.relative_path),
                );
                continue;
            }
        };
        let eligible = is_cargo_registry_source(source);
        let package = InventoryPackage {
            ecosystem: Ecosystem::Cargo,
            name: name.to_string(),
            version: version.to_string(),
            direct: direct_set.contains(name),
            resolved: true,
            advisory_queryable: eligible,
            source_path: file.relative_path.clone(),
            license: None,
            advisory_ids: Vec::new(),
        };
        if !builder.add_package(package)? {
            break;
        }
    }
    Ok(())
}

fn collect_npm_root_direct(
    builder: &mut Builder,
    root_entry: &serde_json::Map<String, Value>,
    file: &SourceFile,
    direct_set: &mut BTreeSet<String>,
) -> Result<()> {
    for section in ["dependencies", "devDependencies", "optionalDependencies"] {
        let Some(Value::Object(map)) = root_entry.get(section) else {
            continue;
        };
        let mut names: Vec<&String> = map.keys().collect();
        names.sort();
        for name in names {
            builder.checkpoint()?;
            if valid_npm_name(name) {
                direct_set.insert(name.clone());
            } else {
                builder.warning(
                    "sca.lockfile_invalid_entry",
                    "npm lockfile root entry contains an invalid dependency name".into(),
                    Some(&file.relative_path),
                );
            }
        }
    }
    Ok(())
}

fn npm_entry_eligible(
    builder: &mut Builder,
    entry: &serde_json::Map<String, Value>,
    file: &SourceFile,
) -> Option<bool> {
    match entry.get("resolved") {
        None => Some(true),
        Some(Value::String(resolved)) => Some(!is_non_registry_npm_source(resolved)),
        Some(_) => {
            builder.error(
                "sca.lockfile_invalid_entry",
                "npm lockfile package entry has a non-string resolved field; entry skipped".into(),
                Some(&file.relative_path),
            );
            None
        }
    }
}

/// Extract a bounded license label recorded in an npm lockfile entry.
///
/// The value is inventory metadata only; RSS does not classify or interpret
/// licenses and never presents this as legal advice.
fn npm_entry_license(entry: &serde_json::Map<String, Value>) -> Option<String> {
    let value = match entry.get("license")? {
        Value::String(value) => value.as_str(),
        Value::Object(object) => object.get("type").and_then(Value::as_str)?,
        _ => return None,
    };
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || !trimmed.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
    {
        return None;
    }
    Some(trimmed.to_string())
}

fn parse_npm_lock(
    builder: &mut Builder,
    file: &SourceFile,
    manifest_direct: &BTreeSet<String>,
) -> Result<()> {
    builder.checkpoint()?;
    let value: Value = match serde_json::from_str(&file.content) {
        Ok(value) => value,
        Err(error) => {
            builder.error(
                "sca.lockfile_parse_error",
                format!(
                    "malformed JSON lockfile at line {}, column {}; dependencies were not analyzed from this file",
                    error.line(),
                    error.column()
                ),
                Some(&file.relative_path),
            );
            return Ok(());
        }
    };
    let Some(root) = value.as_object() else {
        builder.error(
            "sca.lockfile_parse_error",
            "JSON lockfile root is not an object".into(),
            Some(&file.relative_path),
        );
        return Ok(());
    };
    match root.get("lockfileVersion") {
        None => {}
        Some(version) => match version.as_u64() {
            Some(1..=3) => {}
            Some(other) => builder.warning(
                "sca.lockfile_version_unknown",
                format!(
                    "npm lockfile version {other} is outside the documented 1-3 supported range; parsing continued according to the available fields"
                ),
                Some(&file.relative_path),
            ),
            None => builder.warning(
                "sca.lockfile_version_unknown",
                "npm lockfile has a non-numeric lockfileVersion; parsing continued according to the available fields".into(),
                Some(&file.relative_path),
            ),
        },
    }

    let packages_map = match root.get("packages") {
        None => None,
        Some(Value::Object(map)) => Some(map),
        Some(_) => {
            builder.error(
                "sca.lockfile_parse_error",
                "npm lockfile packages field is not an object".into(),
                Some(&file.relative_path),
            );
            return Ok(());
        }
    };
    let dependencies_map = match root.get("dependencies") {
        None => None,
        Some(Value::Object(map)) => Some(map),
        Some(_) => {
            builder.error(
                "sca.lockfile_parse_error",
                "npm lockfile dependencies field is not an object".into(),
                Some(&file.relative_path),
            );
            return Ok(());
        }
    };
    builder.inventory.lockfiles_parsed += 1;

    let mut direct_set: BTreeSet<String> = manifest_direct.clone();
    if let Some(packages_map) = packages_map.filter(|map| !map.is_empty()) {
        if let Some(Value::Object(root_entry)) = packages_map.get("") {
            collect_npm_root_direct(builder, root_entry, file, &mut direct_set)?;
        }
        let mut keys: Vec<&String> = packages_map.keys().collect();
        keys.sort();
        for key in keys {
            builder.checkpoint()?;
            if key.is_empty() {
                continue;
            }
            if !key.starts_with("node_modules/") {
                if let Some(entry) = packages_map.get(key).and_then(Value::as_object) {
                    if entry.contains_key("name") || entry.contains_key("version") {
                        builder.inventory.local_packages_skipped += 1;
                    }
                }
                continue;
            }
            let Some(entry) = packages_map.get(key).and_then(Value::as_object) else {
                builder.error(
                    "sca.lockfile_invalid_entry",
                    "npm lockfile package entry is not an object; entry skipped".into(),
                    Some(&file.relative_path),
                );
                continue;
            };
            if entry.get("link").and_then(Value::as_bool) == Some(true) {
                builder.inventory.local_packages_skipped += 1;
                continue;
            }
            let Some((_, derived_name)) = key.rsplit_once("node_modules/") else {
                builder.error(
                    "sca.lockfile_invalid_entry",
                    "npm lockfile package entry path is malformed; entry skipped".into(),
                    Some(&file.relative_path),
                );
                continue;
            };
            if derived_name.is_empty() {
                builder.error(
                    "sca.lockfile_invalid_entry",
                    "npm lockfile package entry path has no package name; entry skipped".into(),
                    Some(&file.relative_path),
                );
                continue;
            }
            let name = match entry.get("name") {
                Some(Value::String(name)) => name.as_str(),
                Some(_) => {
                    builder.error(
                        "sca.lockfile_invalid_entry",
                        "npm lockfile package entry has a non-string name field; entry skipped"
                            .into(),
                        Some(&file.relative_path),
                    );
                    continue;
                }
                None => derived_name,
            };
            let Some(version) = entry.get("version").and_then(Value::as_str) else {
                builder.error(
                    "sca.lockfile_invalid_entry",
                    "npm lockfile package entry is missing a valid version; entry skipped".into(),
                    Some(&file.relative_path),
                );
                continue;
            };
            if !valid_npm_name(name) || !valid_installed_version(version) {
                builder.error(
                    "sca.lockfile_invalid_entry",
                    "npm lockfile package entry has an invalid name or version; entry skipped"
                        .into(),
                    Some(&file.relative_path),
                );
                continue;
            }
            let Some(eligible) = npm_entry_eligible(builder, entry, file) else {
                continue;
            };
            let top_level = key.as_str() == format!("node_modules/{derived_name}");
            let direct =
                top_level && (direct_set.contains(derived_name) || direct_set.contains(name));
            let package = InventoryPackage {
                ecosystem: Ecosystem::Npm,
                name: name.to_string(),
                version: version.to_string(),
                direct,
                resolved: true,
                advisory_queryable: eligible,
                source_path: file.relative_path.clone(),
                license: npm_entry_license(entry),
                advisory_ids: Vec::new(),
            };
            if !builder.add_package(package)? {
                return Ok(());
            }
        }
    } else if let Some(dependencies_map) = dependencies_map {
        let mut roots: Vec<(&String, &Value)> = dependencies_map.iter().collect();
        roots.sort_by(|left, right| left.0.cmp(right.0));
        let mut stack: Vec<(&str, &Value, usize, bool)> = Vec::new();
        for (name, entry) in roots.into_iter().rev() {
            stack.push((name.as_str(), entry, 0usize, true));
        }
        while let Some((name, entry, depth, top_level)) = stack.pop() {
            builder.checkpoint()?;
            let Some(object) = entry.as_object() else {
                builder.error(
                    "sca.lockfile_invalid_entry",
                    "npm lockfile dependency entry is not an object; entry skipped".into(),
                    Some(&file.relative_path),
                );
                continue;
            };
            let Some(version) = object.get("version").and_then(Value::as_str) else {
                builder.error(
                    "sca.lockfile_invalid_entry",
                    "npm lockfile dependency entry is missing a valid version; entry skipped"
                        .into(),
                    Some(&file.relative_path),
                );
                continue;
            };
            if !valid_npm_name(name) || !valid_installed_version(version) {
                builder.error(
                    "sca.lockfile_invalid_entry",
                    "npm lockfile dependency entry has an invalid name or version; entry skipped"
                        .into(),
                    Some(&file.relative_path),
                );
                continue;
            }
            let eligible = match npm_entry_eligible(builder, object, file) {
                Some(eligible) => eligible,
                None => continue,
            };
            let package = InventoryPackage {
                ecosystem: Ecosystem::Npm,
                name: name.to_string(),
                version: version.to_string(),
                direct: top_level && direct_set.contains(name),
                resolved: true,
                advisory_queryable: eligible,
                source_path: file.relative_path.clone(),
                license: npm_entry_license(object),
                advisory_ids: Vec::new(),
            };
            if !builder.add_package(package)? {
                return Ok(());
            }
            if let Some(Value::Object(nested)) = object.get("dependencies") {
                let next_depth = depth + 1;
                if next_depth > MAX_NPM_NESTING_DEPTH {
                    builder.warning(
                        "sca.lockfile_depth_limit",
                        format!(
                            "npm lockfile dependency nesting exceeds the maximum depth of {MAX_NPM_NESTING_DEPTH}; deeper entries were skipped"
                        ),
                        Some(&file.relative_path),
                    );
                    continue;
                }
                let mut nested_names: Vec<&String> = nested.keys().collect();
                nested_names.sort();
                for nested_name in nested_names.into_iter().rev() {
                    stack.push((
                        nested_name.as_str(),
                        &nested[nested_name],
                        next_depth,
                        false,
                    ));
                }
            }
        }
    }
    Ok(())
}

fn process_ecosystem(
    builder: &mut Builder,
    snapshot: &RepositorySnapshot,
    ecosystem: Ecosystem,
) -> Result<()> {
    let lockfiles = select_lockfiles(snapshot, ecosystem, builder);
    let ecosystem_name = ecosystem.as_str();
    let mut manifests: Vec<&SourceFile> = snapshot
        .files
        .iter()
        .filter(|file| {
            file.kind == DiscoveredFileKind::Manifest
                && file.ecosystem.as_deref() == Some(ecosystem_name)
        })
        .collect();
    manifests.sort_by(|left, right| left.relative_path.cmp(&right.relative_path));

    let mut paired: Vec<Vec<&SourceFile>> = vec![Vec::new(); lockfiles.len()];
    let mut unpaired: Vec<&SourceFile> = Vec::new();
    for manifest in manifests {
        builder.checkpoint()?;
        match nearest_lockfile_index(&manifest.relative_path, &lockfiles) {
            Some(index) => paired[index].push(manifest),
            None => unpaired.push(manifest),
        }
    }

    for (lockfile, manifest_list) in lockfiles.iter().zip(paired.iter()) {
        builder.checkpoint()?;
        let mut direct_set = BTreeSet::new();
        for manifest in manifest_list {
            if let Some(dependencies) = parse_manifest(builder, ecosystem, manifest)? {
                direct_set.extend(dependencies.into_keys());
            }
        }
        if manifest_list.is_empty() {
            builder.warning(
                "sca.manifest_missing",
                "no supported manifest was found for this lockfile; direct/transitive classification may be incomplete".into(),
                Some(&lockfile.relative_path),
            );
        }
        match ecosystem {
            Ecosystem::Cargo => parse_cargo_lock(builder, lockfile, &direct_set)?,
            Ecosystem::Npm => parse_npm_lock(builder, lockfile, &direct_set)?,
        }
        if builder.inventory.truncated {
            return Ok(());
        }
    }

    for manifest in unpaired {
        builder.checkpoint()?;
        let Some(dependencies) = parse_manifest(builder, ecosystem, manifest)? else {
            continue;
        };
        if dependencies.is_empty() {
            continue;
        }
        builder.warning(
            "sca.lockfile_missing",
            format!(
                "no supported lockfile was found for this manifest; {} declared dependency requirement(s) were inventoried but not matched against advisories",
                dependencies.len()
            ),
            Some(&manifest.relative_path),
        );
        for (name, requirement) in dependencies {
            let package = InventoryPackage {
                ecosystem,
                name,
                version: requirement,
                direct: true,
                resolved: false,
                advisory_queryable: false,
                source_path: manifest.relative_path.clone(),
                license: None,
                advisory_ids: Vec::new(),
            };
            if !builder.add_package(package)? {
                break;
            }
        }
        if builder.inventory.truncated {
            break;
        }
    }
    Ok(())
}

/// Build the deterministic dependency inventory for a repository snapshot.
pub fn build_inventory(
    snapshot: &RepositorySnapshot,
    check: &mut dyn FnMut() -> Result<()>,
) -> Result<Inventory> {
    let mut builder = Builder::new(check);

    // Explicitly report recognized but unsupported manifests/lockfiles.
    let mut unsupported: Vec<&SourceFile> = snapshot
        .files
        .iter()
        .filter(|file| {
            matches!(
                file.kind,
                DiscoveredFileKind::UnsupportedManifest | DiscoveredFileKind::UnsupportedLockfile
            )
        })
        .collect();
    unsupported.sort_by(|left, right| left.relative_path.cmp(&right.relative_path));
    for file in unsupported {
        builder.checkpoint()?;
        builder.inventory.unsupported_files += 1;
        let kind = match file.kind {
            DiscoveredFileKind::UnsupportedManifest => "manifest",
            DiscoveredFileKind::UnsupportedLockfile => "lockfile",
            _ => "file",
        };
        let ecosystem = file.ecosystem.as_deref().unwrap_or("unsupported");
        builder.warning(
            "sca.unsupported_ecosystem",
            format!(
                "recognized {kind} for ecosystem '{ecosystem}' is not supported by the SCA engine; its dependencies were not analyzed"
            ),
            Some(&file.relative_path),
        );
    }
    if builder.inventory.unsupported_files > 0 {
        builder.info(
            "sca.supported_ecosystems",
            "this release provides SCA dependency inventory and OSV matching for Cargo (crates.io) and npm lockfiles only".into(),
            None,
        );
    }

    for ecosystem in [Ecosystem::Cargo, Ecosystem::Npm] {
        if builder.inventory.truncated {
            break;
        }
        process_ecosystem(&mut builder, snapshot, ecosystem)?;
    }

    if builder.inventory.suppressed_diagnostics > 0 {
        let suppressed = builder.inventory.suppressed_diagnostics;
        builder
            .inventory
            .diagnostics
            .push(
                Diagnostic::warning(
                    "sca.diagnostics_truncated",
                    format!(
                        "{suppressed} additional SCA diagnostic(s) were suppressed after the {MAX_SCA_DIAGNOSTICS}-diagnostic limit"
                    ),
                )
                .with_engine(ENGINE_NAME),
            );
    }

    let mut inventory = builder.inventory;
    inventory.unresolved_packages = inventory.packages.iter().filter(|p| !p.resolved).count();
    inventory.non_registry_packages = inventory
        .packages
        .iter()
        .filter(|p| p.resolved && !p.advisory_queryable)
        .count();

    inventory.packages.sort_by(|left, right| {
        (
            left.source_path.as_str(),
            left.ecosystem,
            left.name.as_str(),
            left.version.as_str(),
        )
            .cmp(&(
                right.source_path.as_str(),
                right.ecosystem,
                right.name.as_str(),
                right.version.as_str(),
            ))
    });
    let mut deduped: Vec<InventoryPackage> = Vec::with_capacity(inventory.packages.len());
    for package in inventory.packages {
        if let Some(previous) = deduped.last_mut() {
            if previous.source_path == package.source_path
                && previous.ecosystem == package.ecosystem
                && previous.name == package.name
                && previous.version == package.version
            {
                previous.direct |= package.direct;
                previous.resolved |= package.resolved;
                previous.advisory_queryable |= package.advisory_queryable;
                continue;
            }
        }
        deduped.push(package);
    }
    inventory.packages = deduped;
    Ok(inventory)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rss_core::config::Config;
    use rss_core::discovery::discover_repository;

    fn snapshot(files: &[(&str, &str)]) -> RepositorySnapshot {
        let dir = tempfile::tempdir().unwrap();
        for (path, content) in files {
            let full = dir.path().join(path);
            if let Some(parent) = full.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(full, content).unwrap();
        }
        discover_repository(dir.path(), &Config::default()).unwrap()
    }

    fn inventory(files: &[(&str, &str)]) -> Inventory {
        let snapshot = snapshot(files);
        build_inventory(&snapshot, &mut || Ok(())).unwrap()
    }

    #[test]
    fn cargo_lock_inventory_marks_direct_and_transitive() {
        let inv = inventory(&[
            (
                "Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = \"1\"\nrenamed = { package = \"actual-crate\", version = \"2\" }\n",
            ),
            (
                "Cargo.lock",
                "version = 3\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.200\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"abc\"\n\n[[package]]\nname = \"actual-crate\"\nversion = \"2.1.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"transitive\"\nversion = \"0.3.0\"\nsource = \"sparse+https://index.crates.io/\"\n\n[[package]]\nname = \"gitdep\"\nversion = \"0.1.0\"\nsource = \"git+https://example.test/gitdep.git#abc\"\n",
            ),
        ]);
        assert_eq!(inv.lockfiles_parsed, 1);
        assert_eq!(inv.manifests_parsed, 1);
        assert_eq!(inv.packages.len(), 4);
        assert_eq!(inv.local_packages_skipped, 1);
        assert_eq!(inv.non_registry_packages, 1);
        let serde = inv.packages.iter().find(|p| p.name == "serde").unwrap();
        assert!(serde.direct && serde.resolved && serde.advisory_queryable);
        let actual = inv
            .packages
            .iter()
            .find(|p| p.name == "actual-crate")
            .unwrap();
        assert!(actual.direct);
        let transitive = inv
            .packages
            .iter()
            .find(|p| p.name == "transitive")
            .unwrap();
        assert!(!transitive.direct && transitive.advisory_queryable);
        let gitdep = inv.packages.iter().find(|p| p.name == "gitdep").unwrap();
        assert!(!gitdep.direct && !gitdep.advisory_queryable);
    }

    #[test]
    fn cargo_manifest_without_lockfile_is_inventoried_unresolved() {
        let inv = inventory(&[(
            "Cargo.toml",
            "[package]\nname = \"app\"\n\n[dependencies]\nserde = \"1\"\n\n[target.'cfg(unix)'.dev-dependencies]\nlibc = \"0.2\"\n",
        )]);
        assert_eq!(inv.manifests_parsed, 1);
        assert_eq!(inv.unresolved_packages, 2);
        assert_eq!(inv.packages.len(), 2);
        assert!(inv
            .packages
            .iter()
            .all(|p| !p.resolved && !p.advisory_queryable && p.direct));
        assert!(inv
            .diagnostics
            .iter()
            .any(|d| d.code == "sca.lockfile_missing"));
    }

    #[test]
    fn npm_package_lock_v3_inventory_handles_scopes_and_transitive() {
        let inv = inventory(&[
            (
                "package.json",
                r#"{"dependencies":{"express":"^4.18.0"},"devDependencies":{"@scope/tool":"1.0.0"}}"#,
            ),
            (
                "package-lock.json",
                r#"{
                  "lockfileVersion": 3,
                  "packages": {
                    "": {"name": "app", "dependencies": {"express": "^4.18.0"}, "devDependencies": {"@scope/tool": "1.0.0"}},
                    "node_modules/express": {"version": "4.18.1", "license": "MIT"},
                    "node_modules/@scope/tool": {"version": "1.0.0", "license": {"type": "Apache-2.0"}},
                    "node_modules/accepts": {"version": "1.3.8"},
                    "node_modules/express/node_modules/ms": {"version": "2.1.3"},
                    "packages/local-lib": {"name": "local-lib", "version": "0.1.0"},
                    "node_modules/local-lib": {"link": true, "resolved": "packages/local-lib"}
                  }
                }"#,
            ),
        ]);
        assert_eq!(inv.packages.len(), 4);
        assert_eq!(inv.local_packages_skipped, 2);
        let express = inv.packages.iter().find(|p| p.name == "express").unwrap();
        assert!(express.direct && express.advisory_queryable);
        assert_eq!(express.license.as_deref(), Some("MIT"));
        let scoped = inv
            .packages
            .iter()
            .find(|p| p.name == "@scope/tool")
            .unwrap();
        assert!(scoped.direct);
        assert_eq!(scoped.license.as_deref(), Some("Apache-2.0"));
        let accepts = inv.packages.iter().find(|p| p.name == "accepts").unwrap();
        assert!(!accepts.direct);
        let ms = inv.packages.iter().find(|p| p.name == "ms").unwrap();
        assert!(!ms.direct);
    }

    #[test]
    fn npm_lock_v1_nested_dependencies_and_non_registry_sources() {
        let inv = inventory(&[
            ("package.json", r#"{"dependencies":{"a":"1.0.0"}}"#),
            (
                "package-lock.json",
                r#"{
                  "lockfileVersion": 1,
                  "dependencies": {
                    "a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0"}}},
                    "b": {"version": "2.0.0"},
                    "gitpkg": {"version": "0.1.0", "resolved": "git+https://example.test/x.git"}
                  }
                }"#,
            ),
        ]);
        let a = inv.packages.iter().find(|p| p.name == "a").unwrap();
        assert!(a.direct);
        let b_entries: Vec<_> = inv.packages.iter().filter(|p| p.name == "b").collect();
        assert_eq!(b_entries.len(), 1);
        assert!(!b_entries[0].direct);
        let gitpkg = inv.packages.iter().find(|p| p.name == "gitpkg").unwrap();
        assert!(!gitpkg.advisory_queryable);
        assert_eq!(inv.non_registry_packages, 1);
    }

    #[test]
    fn unsupported_ecosystems_and_duplicate_lockfiles_are_explicit() {
        let inv = inventory(&[
            ("go.mod", "module example.test/app\n"),
            ("requirements.txt", "flask==3.0.0\n"),
            ("yarn.lock", "# yarn lockfile v1\n"),
            ("package.json", r#"{"dependencies":{"a":"1.0.0"}}"#),
            (
                "package-lock.json",
                r#"{"lockfileVersion":3,"packages":{"":{},"node_modules/a":{"version":"1.0.0"}}}"#,
            ),
            (
                "npm-shrinkwrap.json",
                r#"{"lockfileVersion":3,"packages":{"":{},"node_modules/a":{"version":"1.0.0"}}}"#,
            ),
        ]);
        assert_eq!(inv.unsupported_files, 3);
        let unsupported_codes = inv
            .diagnostics
            .iter()
            .filter(|d| d.code == "sca.unsupported_ecosystem")
            .count();
        assert_eq!(unsupported_codes, 3);
        assert!(inv
            .diagnostics
            .iter()
            .any(|d| d.code == "sca.duplicate_lockfile"));
        assert_eq!(inv.packages.len(), 1);
    }

    #[test]
    fn malformed_manifest_and_lockfile_emit_errors_without_panicking() {
        let inv = inventory(&[
            ("Cargo.toml", "[package\nname = "),
            ("package.json", r#"{"dependencies":{"a":"1.0.0"}}"#),
            ("package-lock.json", "{not json"),
            (
                "other/package.json",
                r#"{"dependencies":{"ok":"1.0.0","bad":"1.0.0"}}"#,
            ),
            (
                "other/package-lock.json",
                r#"{"lockfileVersion":3,"packages":{"":{},"node_modules/ok":{"version":"1.0.0"},"node_modules/bad":{"version":"not a version"}}}"#,
            ),
        ]);
        assert_eq!(inv.manifests_parsed, 2);
        assert!(inv.parse_errors >= 3);
        assert!(inv
            .diagnostics
            .iter()
            .any(|d| d.code == "sca.manifest_parse_error"));
        assert!(inv
            .diagnostics
            .iter()
            .any(|d| d.code == "sca.lockfile_parse_error"));
        assert!(inv
            .diagnostics
            .iter()
            .any(|d| d.code == "sca.lockfile_invalid_entry"));
        assert_eq!(inv.packages.len(), 1);
        assert_eq!(inv.packages[0].name, "ok");
    }

    #[test]
    fn name_validation_rejects_hostile_values() {
        assert!(valid_cargo_name("serde_json"));
        assert!(valid_cargo_name("tokio-util"));
        assert!(!valid_cargo_name(""));
        assert!(!valid_cargo_name("has space"));
        assert!(!valid_cargo_name("../escape"));
        assert!(valid_npm_name("@scope/pkg"));
        assert!(valid_npm_name("left-pad"));
        assert!(!valid_npm_name("@scope"));
        assert!(!valid_npm_name("bad|name"));
        assert!(!valid_npm_name("has space"));
        assert!(!valid_npm_name("../x"));
        assert!(!valid_npm_name("foo/bar"));
        assert!(!valid_npm_name("@scope/.hidden"));
        assert!(valid_npm_name("lodash.merge"));
        assert!(valid_npm_name("@scope/pkg.js"));
    }
}
