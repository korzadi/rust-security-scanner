//! Deterministic repository snapshot passed to analysis engines.

use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::model::Diagnostic;

/// Classification assigned to a discovered text file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DiscoveredFileKind {
    /// Source file in a language with implemented static-analysis rules.
    Source,
    /// Package manifest in a supported ecosystem.
    Manifest,
    /// Dependency lockfile in a supported ecosystem.
    Lockfile,
    /// Readable UTF-8 text that is not source code, a manifest, or a lockfile.
    #[default]
    OtherText,
    /// Source file in a recognized language without implemented rules.
    UnsupportedSource,
    /// Package manifest in a recognized but unsupported ecosystem.
    UnsupportedManifest,
    /// Lockfile in a recognized but unsupported format or ecosystem.
    UnsupportedLockfile,
}

impl DiscoveredFileKind {
    /// Stable machine-readable identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Manifest => "manifest",
            Self::Lockfile => "lockfile",
            Self::OtherText => "other_text",
            Self::UnsupportedSource => "unsupported_source",
            Self::UnsupportedManifest => "unsupported_manifest",
            Self::UnsupportedLockfile => "unsupported_lockfile",
        }
    }

    /// Whether this file is recognized but unsupported for analysis.
    pub const fn is_unsupported(self) -> bool {
        matches!(
            self,
            Self::UnsupportedSource | Self::UnsupportedManifest | Self::UnsupportedLockfile
        )
    }
}

impl fmt::Display for DiscoveredFileKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Kind of filesystem entry that was not admitted into the snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkippedEntryKind {
    File,
    Directory,
    Symlink,
    Other,
}

impl SkippedEntryKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Directory => "directory",
            Self::Symlink => "symlink",
            Self::Other => "other",
        }
    }
}

impl fmt::Display for SkippedEntryKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Reason a filesystem entry was skipped during discovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    /// Symbolic links are never followed.
    Symlink,
    /// File is binary or not valid UTF-8.
    Binary,
    /// File exceeds `scan.max_file_size_bytes`.
    TooLarge,
    /// Reading the file would exceed `scan.max_total_bytes`.
    TotalBytesLimit,
    /// Directory depth exceeds `scan.max_depth`.
    DepthLimit,
    /// Permission bits or filesystem access do not allow reading.
    PermissionDenied,
    /// File or directory could not be read for another operational reason.
    Unreadable,
    /// FIFOs, sockets, devices and other non-regular files are not opened.
    SpecialFile,
    /// File name is not valid UTF-8 or not a safe single path component.
    InvalidName,
    /// Resolved path escaped the canonical scan root or crossed a symlink.
    UnsafePath,
    /// An internal traversal guard was reached.
    EntryLimit,
}

impl SkipReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Symlink => "symlink",
            Self::Binary => "binary",
            Self::TooLarge => "too_large",
            Self::TotalBytesLimit => "total_bytes_limit",
            Self::DepthLimit => "depth_limit",
            Self::PermissionDenied => "permission_denied",
            Self::Unreadable => "unreadable",
            Self::SpecialFile => "special_file",
            Self::InvalidName => "invalid_name",
            Self::UnsafePath => "unsafe_path",
            Self::EntryLimit => "entry_limit",
        }
    }
}

impl fmt::Display for SkipReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A filesystem entry that discovery deliberately did not admit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedEntry {
    /// Repository-relative path (or lossy path for invalid names).
    pub path: String,
    pub kind: SkippedEntryKind,
    pub reason: SkipReason,
}

/// A readable UTF-8 text file discovered inside the scan root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceFile {
    /// Repository-relative path using forward slashes.
    pub relative_path: String,
    /// File content (bounded by discovery limits).
    pub content: String,
    /// Original file size in bytes, bounded by the configured maximum.
    pub size_bytes: u64,
    /// Discovery classification.
    pub kind: DiscoveredFileKind,
    /// Lowercase language identifier when the file is source code.
    pub language: Option<String>,
    /// Lowercase package ecosystem for manifests and lockfiles.
    pub ecosystem: Option<String>,
}

impl SourceFile {
    /// Construct a classified text file.
    pub fn new(
        relative_path: impl Into<String>,
        content: impl Into<String>,
        kind: DiscoveredFileKind,
        language: Option<String>,
        ecosystem: Option<String>,
    ) -> Self {
        let content = content.into();
        Self {
            relative_path: relative_path.into(),
            size_bytes: content.len() as u64,
            content,
            kind,
            language,
            ecosystem,
        }
    }

    /// File name without directory components.
    pub fn file_name(&self) -> &str {
        self.relative_path
            .rsplit('/')
            .next()
            .unwrap_or(self.relative_path.as_str())
    }

    /// Lowercase file extension without the dot.
    pub fn extension(&self) -> Option<String> {
        self.file_name()
            .rsplit_once('.')
            .map(|(_, ext)| ext.to_ascii_lowercase())
    }

    /// Line count (used for diagnostics/tests).
    pub fn line_count(&self) -> usize {
        self.content.lines().count()
    }

    /// Whether this is source in a language with implemented rules.
    pub fn is_supported_source(&self) -> bool {
        self.kind == DiscoveredFileKind::Source
    }
}

/// Bounded repository snapshot with honest discovery diagnostics.
#[derive(Debug, Clone, Default)]
pub struct RepositorySnapshot {
    /// Canonical scan root used by discovery.
    pub root: PathBuf,
    /// Discovered readable text files, sorted deterministically by path.
    pub files: Vec<SourceFile>,
    /// Relative paths of supported manifest files present in `files`.
    pub manifests: Vec<String>,
    /// Relative paths of supported lockfiles present in `files`.
    pub lockfiles: Vec<String>,
    /// Relative paths of recognized but unsupported source, manifest or lockfile files.
    pub unsupported: Vec<String>,
    /// Sum of admitted text file sizes.
    pub total_bytes: u64,
    /// Entries skipped intentionally or due to limits/errors.
    pub skipped: Vec<SkippedEntry>,
    /// Number of excluded directories that were not descended into.
    pub excluded_directories: usize,
    /// Number of files matched by configured exclusion globs.
    pub excluded_files: usize,
    /// Discovery warnings and limit notifications.
    pub diagnostics: Vec<Diagnostic>,
    /// True when a discovery limit was reached.
    pub truncated: bool,
}

impl RepositorySnapshot {
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            ..Self::default()
        }
    }

    /// Find a file by exact relative path.
    pub fn file(&self, relative_path: &str) -> Option<&SourceFile> {
        self.files
            .iter()
            .find(|file| file.relative_path == relative_path)
    }

    /// Find files whose file name equals one of the provided names.
    pub fn files_named<'a>(&'a self, names: &'a [&'a str]) -> impl Iterator<Item = &'a SourceFile> {
        self.files
            .iter()
            .filter(move |file| names.contains(&file.file_name()))
    }

    /// Iterate files with one of the provided lowercase extensions.
    pub fn files_with_extensions<'a>(
        &'a self,
        extensions: &'a [&'a str],
    ) -> impl Iterator<Item = &'a SourceFile> {
        self.files.iter().filter(move |file| {
            file.extension()
                .map(|ext| extensions.contains(&ext.as_str()))
                .unwrap_or(false)
        })
    }

    /// Total content bytes actually held in memory.
    pub fn loaded_bytes(&self) -> u64 {
        self.files.iter().map(|file| file.size_bytes).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_file_helpers_use_relative_names() {
        let file = SourceFile::new(
            "src/deep/main.rs",
            "fn main() {}\n",
            DiscoveredFileKind::Source,
            Some("rust".into()),
            None,
        );
        assert_eq!(file.file_name(), "main.rs");
        assert_eq!(file.extension().as_deref(), Some("rs"));
        assert_eq!(file.line_count(), 1);
        assert!(file.is_supported_source());
    }

    #[test]
    fn snapshot_filters_files_deterministically() {
        let mut snapshot = RepositorySnapshot::new(PathBuf::from("/tmp/repo"));
        snapshot.files.push(SourceFile::new(
            "a.py",
            "",
            DiscoveredFileKind::Source,
            Some("python".into()),
            None,
        ));
        snapshot.files.push(SourceFile::new(
            "b.rs",
            "",
            DiscoveredFileKind::Source,
            Some("rust".into()),
            None,
        ));
        assert_eq!(snapshot.files_with_extensions(&["rs"]).count(), 1);
        assert_eq!(snapshot.files_named(&["a.py"]).count(), 1);
        assert!(snapshot.file("b.rs").is_some());
        assert!(snapshot.file("missing.rs").is_none());
    }

    #[test]
    fn classification_helpers_are_stable() {
        assert_eq!(DiscoveredFileKind::Source.as_str(), "source");
        assert!(DiscoveredFileKind::UnsupportedSource.is_unsupported());
        assert!(!DiscoveredFileKind::Manifest.is_unsupported());
        assert_eq!(SkipReason::Symlink.to_string(), "symlink");
        assert_eq!(SkippedEntryKind::Directory.to_string(), "directory");
    }
}
