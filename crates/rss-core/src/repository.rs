//! Deterministic repository snapshot passed to analysis engines.

use std::path::PathBuf;

use crate::model::Diagnostic;

/// A readable UTF-8 text file discovered inside the scan root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceFile {
    /// Repository-relative path using forward slashes.
    pub relative_path: String,
    /// File content (bounded by discovery limits).
    pub content: String,
    /// Original file size in bytes.
    pub size_bytes: u64,
}

impl SourceFile {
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
}

/// Bounded repository snapshot with honest discovery diagnostics.
#[derive(Debug, Clone, Default)]
pub struct RepositorySnapshot {
    /// Canonical scan root used by discovery.
    pub root: PathBuf,
    /// Discovered readable text files, sorted deterministically by path.
    pub files: Vec<SourceFile>,
    /// Relative paths of recognized manifest files present in `files`.
    pub manifests: Vec<String>,
    /// Relative paths of recognized lockfiles present in `files`.
    pub lockfiles: Vec<String>,
    /// Relative paths of recognized but unsupported metadata files.
    pub unsupported: Vec<String>,
    /// Sum of discovered file sizes (not necessarily all read).
    pub total_bytes: u64,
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
        let file = SourceFile {
            relative_path: "src/deep/main.rs".into(),
            content: "fn main() {}\n".into(),
            size_bytes: 13,
        };
        assert_eq!(file.file_name(), "main.rs");
        assert_eq!(file.extension().as_deref(), Some("rs"));
        assert_eq!(file.line_count(), 1);
    }

    #[test]
    fn snapshot_filters_files_deterministically() {
        let mut snapshot = RepositorySnapshot::new(PathBuf::from("/tmp/repo"));
        snapshot.files.push(SourceFile {
            relative_path: "a.py".into(),
            content: String::new(),
            size_bytes: 0,
        });
        snapshot.files.push(SourceFile {
            relative_path: "b.rs".into(),
            content: String::new(),
            size_bytes: 0,
        });
        assert_eq!(snapshot.files_with_extensions(&["rs"]).count(), 1);
        assert_eq!(snapshot.files_named(&["a.py"]).count(), 1);
        assert!(snapshot.file("b.rs").is_some());
        assert!(snapshot.file("missing.rs").is_none());
    }
}
