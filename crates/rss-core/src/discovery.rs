//! Bounded, symlink-safe repository discovery.
//!
//! Discovery walks a repository without ever following symbolic links, applies
//! configured resource and exclusion limits, and classifies files into
//! supported source/manifests/lockfiles, other text, or unsupported categories.

use std::collections::{BTreeMap, VecDeque};
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use regex::RegexSet;
use serde::{Deserialize, Serialize};

use crate::cancel::CancellationToken;
use crate::clock::now_rfc3339;
use crate::config::Config;
use crate::context::ScanLimits;
use crate::error::{Result, RssError};
use crate::model::{Diagnostic, ToolInfo};
use crate::redact::Redactor;
use crate::repository::{
    DiscoveredFileKind, RepositorySnapshot, SkipReason, SkippedEntry, SkippedEntryKind, SourceFile,
};
use crate::version::SCHEMA_VERSION;

/// Discovery limitation disclosure included in every report.
pub const DISCOVERY_LIMITATIONS: &[&str] = &[
    "Discovery inventories file metadata only; it does not inspect content for vulnerabilities or determine whether the target is secure.",
    "Symbolic links are never followed and are listed under skipped.",
    "Unsupported source languages, manifests and lockfiles are listed under unsupported and are not analyzed by language- or ecosystem-specific engines.",
    "Skipped entries and diagnostics describe incomplete coverage; truncated=true means a resource limit stopped discovery.",
    "A clean discovery does not prove that a repository is free of vulnerabilities.",
];

/// Versioned, redacted discovery report suitable for terminal and JSON output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryReport {
    pub schema_version: String,
    pub tool: ToolInfo,
    pub generated_at: String,
    pub root: String,
    pub summary: DiscoverySummary,
    /// Detected source languages and file counts (including unsupported languages).
    pub languages: BTreeMap<String, usize>,
    pub manifests: Vec<String>,
    pub lockfiles: Vec<String>,
    /// Metadata for admitted text files. File contents are never included.
    pub files: Vec<DiscoveredFile>,
    pub unsupported: Vec<UnsupportedFile>,
    pub skipped: Vec<SkippedEntry>,
    pub diagnostics: Vec<Diagnostic>,
    pub limitations: Vec<String>,
}

/// Aggregate discovery inventory counts.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DiscoverySummary {
    /// Number of admitted readable UTF-8 text files in `files`.
    pub total_files: usize,
    pub supported_source_files: usize,
    pub unsupported_source_files: usize,
    pub manifests: usize,
    pub lockfiles: usize,
    pub unsupported_manifests: usize,
    pub unsupported_lockfiles: usize,
    pub other_text_files: usize,
    /// Sum of unsupported source, manifest and lockfile counts.
    pub unsupported_files: usize,
    pub skipped_entries: usize,
    pub binary_files: usize,
    pub excluded_directories: usize,
    pub excluded_files: usize,
    pub total_bytes: u64,
    /// True when a resource limit stopped or truncated discovery.
    pub truncated: bool,
}

/// Metadata for one discovered text file. Content is intentionally omitted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredFile {
    pub path: String,
    pub kind: DiscoveredFileKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecosystem: Option<String>,
    pub size_bytes: u64,
    pub lines: usize,
}

/// Recognized but unsupported file entry with an explicit reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsupportedFile {
    pub path: String,
    pub kind: DiscoveredFileKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecosystem: Option<String>,
    pub reason: String,
}

impl DiscoveryReport {
    /// Build a redacted report from a bounded snapshot.
    pub fn from_snapshot(snapshot: &RepositorySnapshot) -> Self {
        let redactor = Redactor::new();
        let mut languages: BTreeMap<String, usize> = BTreeMap::new();
        let mut files = Vec::with_capacity(snapshot.files.len());
        let mut unsupported = Vec::new();

        for file in &snapshot.files {
            let path = redactor.redact_text(&file.relative_path);
            let language = file
                .language
                .as_deref()
                .map(|value| redactor.redact_text(value));
            let ecosystem = file
                .ecosystem
                .as_deref()
                .map(|value| redactor.redact_text(value));
            if let Some(language) = &language {
                *languages.entry(language.clone()).or_insert(0) += 1;
            }
            if file.kind.is_unsupported() {
                unsupported.push(UnsupportedFile {
                    path: path.clone(),
                    kind: file.kind,
                    language: language.clone(),
                    ecosystem: ecosystem.clone(),
                    reason: redactor.redact_text(&unsupported_reason(file)),
                });
            }
            files.push(DiscoveredFile {
                path,
                kind: file.kind,
                language,
                ecosystem,
                size_bytes: file.size_bytes,
                lines: file.line_count(),
            });
        }

        let skipped: Vec<SkippedEntry> = snapshot
            .skipped
            .iter()
            .map(|entry| SkippedEntry {
                path: redactor.redact_text(&entry.path),
                kind: entry.kind,
                reason: entry.reason,
            })
            .collect();
        let diagnostics = snapshot
            .diagnostics
            .iter()
            .cloned()
            .map(|mut diagnostic| {
                diagnostic.redact_in_place(&redactor);
                diagnostic
            })
            .collect();

        let summary = DiscoverySummary {
            total_files: files.len(),
            supported_source_files: files
                .iter()
                .filter(|file| file.kind == DiscoveredFileKind::Source)
                .count(),
            unsupported_source_files: files
                .iter()
                .filter(|file| file.kind == DiscoveredFileKind::UnsupportedSource)
                .count(),
            manifests: snapshot.manifests.len(),
            lockfiles: snapshot.lockfiles.len(),
            unsupported_manifests: files
                .iter()
                .filter(|file| file.kind == DiscoveredFileKind::UnsupportedManifest)
                .count(),
            unsupported_lockfiles: files
                .iter()
                .filter(|file| file.kind == DiscoveredFileKind::UnsupportedLockfile)
                .count(),
            other_text_files: files
                .iter()
                .filter(|file| file.kind == DiscoveredFileKind::OtherText)
                .count(),
            unsupported_files: unsupported.len(),
            skipped_entries: skipped.len(),
            binary_files: skipped
                .iter()
                .filter(|entry| entry.reason == SkipReason::Binary)
                .count(),
            excluded_directories: snapshot.excluded_directories,
            excluded_files: snapshot.excluded_files,
            total_bytes: snapshot.files.iter().map(|file| file.size_bytes).sum(),
            truncated: snapshot.truncated,
        };

        Self {
            schema_version: SCHEMA_VERSION.to_string(),
            tool: ToolInfo::default(),
            generated_at: now_rfc3339(),
            root: redactor.redact_text(&snapshot.root.to_string_lossy()),
            summary,
            languages,
            manifests: snapshot
                .manifests
                .iter()
                .map(|path| redactor.redact_text(path))
                .collect(),
            lockfiles: snapshot
                .lockfiles
                .iter()
                .map(|path| redactor.redact_text(path))
                .collect(),
            files,
            unsupported,
            skipped,
            diagnostics,
            limitations: DISCOVERY_LIMITATIONS
                .iter()
                .map(|line| (*line).to_string())
                .collect(),
        }
    }
}

fn unsupported_reason(file: &SourceFile) -> String {
    match file.kind {
        DiscoveredFileKind::UnsupportedSource => format!(
            "language '{}' is recognized but unsupported: no static-analysis rules are implemented for it",
            file.language.as_deref().unwrap_or("unknown")
        ),
        DiscoveredFileKind::UnsupportedManifest => format!(
            "ecosystem '{}' manifest is recognized but unsupported by the SCA engine",
            file.ecosystem.as_deref().unwrap_or("unknown")
        ),
        DiscoveredFileKind::UnsupportedLockfile => format!(
            "lockfile '{}' for ecosystem '{}' is recognized but unsupported by the SCA engine",
            file.file_name(),
            file.ecosystem.as_deref().unwrap_or("unknown")
        ),
        _ => String::new(),
    }
}

/// Discover a local repository using default cancellation and configuration
/// validation.
pub fn discover_repository(root: impl AsRef<Path>, config: &Config) -> Result<RepositorySnapshot> {
    discover_repository_with_cancellation(root.as_ref(), config, CancellationToken::new())
}

/// Discover a local repository, honoring cooperative cancellation and the
/// configured timeout and resource limits.
pub fn discover_repository_with_cancellation(
    root: &Path,
    config: &Config,
    cancellation: CancellationToken,
) -> Result<RepositorySnapshot> {
    config.validate()?;
    let limits = ScanLimits::from_config(config);
    limits.validate()?;

    let root = validate_root(root)?;
    let exclude_globs = build_exclude_globs(&config.scan.exclude_globs)?;
    let deadline = Instant::now() + Duration::from_secs(limits.timeout_seconds);
    let directories_limit = limits.max_files.saturating_mul(8).clamp(256, 1_000_000);
    let entries_limit = limits.max_files.saturating_mul(8).clamp(256, 2_000_000);

    let walker = DiscoveryWalker {
        root: root.clone(),
        config,
        limits,
        cancellation,
        deadline,
        exclude_globs,
        snapshot: RepositorySnapshot::new(root),
        directories_seen: 0,
        directories_limit,
        entries_seen: 0,
        entries_limit,
        candidate_files: 0,
        stop: false,
    };
    walker.run()
}

fn validate_root(root: &Path) -> Result<PathBuf> {
    let canonical = fs::canonicalize(root).map_err(|err| match err.kind() {
        io::ErrorKind::NotFound => RssError::NotFound(format!(
            "repository path '{}' does not exist",
            root.display()
        )),
        io::ErrorKind::PermissionDenied => RssError::UnsafePath(format!(
            "permission denied while resolving repository path '{}'",
            root.display()
        )),
        kind => RssError::UnsafePath(format!(
            "repository path '{}' cannot be resolved ({kind:?})",
            root.display()
        )),
    })?;
    let metadata = fs::metadata(&canonical).map_err(|err| match err.kind() {
        io::ErrorKind::PermissionDenied => RssError::UnsafePath(format!(
            "permission denied while reading repository metadata '{}'",
            canonical.display()
        )),
        _ => RssError::UnsafePath(format!(
            "repository metadata could not be read for '{}'",
            canonical.display()
        )),
    })?;
    if !metadata.is_dir() {
        return Err(RssError::UnsafePath(format!(
            "repository path '{}' is not a directory",
            canonical.display()
        )));
    }
    if !directory_has_access_bits(&metadata) {
        return Err(RssError::UnsafePath(format!(
            "repository directory '{}' is not readable and traversable (permission bits)",
            canonical.display()
        )));
    }
    Ok(canonical)
}

struct DiscoveryWalker<'a> {
    root: PathBuf,
    config: &'a Config,
    limits: ScanLimits,
    cancellation: CancellationToken,
    deadline: Instant,
    exclude_globs: RegexSet,
    snapshot: RepositorySnapshot,
    directories_seen: usize,
    directories_limit: usize,
    entries_seen: usize,
    entries_limit: usize,
    candidate_files: usize,
    stop: bool,
}

impl DiscoveryWalker<'_> {
    fn checkpoint(&self) -> Result<()> {
        if self.cancellation.is_cancelled() {
            return Err(RssError::Cancelled);
        }
        if Instant::now() >= self.deadline {
            return Err(RssError::Timeout("repository discovery timed out".into()));
        }
        Ok(())
    }

    fn run(mut self) -> Result<RepositorySnapshot> {
        let mut queue: VecDeque<(String, PathBuf, usize)> = VecDeque::new();
        queue.push_back((String::new(), self.root.clone(), 0));

        while let Some((relative_dir, absolute_dir, depth)) = queue.pop_front() {
            if self.stop {
                break;
            }
            self.checkpoint()?;
            if self.directories_seen >= self.directories_limit {
                self.mark_entry_limit();
                break;
            }
            self.directories_seen += 1;

            let directory = match fs::read_dir(&absolute_dir) {
                Ok(directory) => directory,
                Err(err) => {
                    if relative_dir.is_empty() {
                        return Err(root_read_error(&absolute_dir, &err));
                    }
                    self.record_directory_error(&relative_dir, &err);
                    continue;
                }
            };

            let mut entries: Vec<(OsString, fs::DirEntry)> = Vec::new();
            for entry in directory {
                match entry {
                    Ok(entry) => {
                        let name = entry.file_name();
                        entries.push((name, entry));
                    }
                    Err(err) => {
                        self.snapshot.diagnostics.push(
                            Diagnostic::error(
                                "discovery.directory_entry_error",
                                format!(
                                    "failed to read a directory entry ({:?}); listing may be incomplete",
                                    err.kind()
                                ),
                            )
                            .with_context(if relative_dir.is_empty() {
                                ".".to_string()
                            } else {
                                relative_dir.clone()
                            }),
                        );
                    }
                }
            }
            entries.sort_by(|left, right| left.0.cmp(&right.0));

            for (name, entry) in entries {
                if self.stop {
                    break;
                }
                self.checkpoint()?;
                self.handle_entry(&mut queue, &relative_dir, depth, name, entry)?;
            }
        }

        self.snapshot
            .files
            .sort_by(|left, right| left.relative_path.cmp(&right.relative_path));
        self.snapshot.manifests.sort();
        self.snapshot.lockfiles.sort();
        self.snapshot.unsupported.sort();
        self.snapshot.skipped.sort_by(|left, right| {
            left.path
                .cmp(&right.path)
                .then_with(|| left.kind.as_str().cmp(right.kind.as_str()))
                .then_with(|| left.reason.as_str().cmp(right.reason.as_str()))
        });
        self.snapshot.total_bytes = self.snapshot.files.iter().map(|file| file.size_bytes).sum();

        let unsupported_count = self
            .snapshot
            .files
            .iter()
            .filter(|file| file.kind.is_unsupported())
            .count();
        if unsupported_count > 0 {
            self.snapshot.diagnostics.push(Diagnostic::warning(
                "discovery.unsupported_files",
                format!(
                    "{unsupported_count} recognized file(s) use unsupported languages or formats; see the unsupported list"
                ),
            ));
        }
        let binary_count = self
            .snapshot
            .skipped
            .iter()
            .filter(|entry| entry.reason == SkipReason::Binary)
            .count();
        if binary_count > 0 {
            self.snapshot.diagnostics.push(Diagnostic::info(
                "discovery.binary_files_skipped",
                format!("{binary_count} binary or non-UTF-8 file(s) were skipped"),
            ));
        }

        Ok(self.snapshot)
    }

    fn mark_entry_limit(&mut self) {
        self.stop = true;
        self.snapshot.truncated = true;
        self.snapshot.diagnostics.push(Diagnostic::warning(
            "discovery.directory_limit",
            format!(
                "directory entry guard ({}) reached; discovery stopped",
                self.directories_limit
            ),
        ));
    }

    fn handle_entry(
        &mut self,
        queue: &mut VecDeque<(String, PathBuf, usize)>,
        relative_dir: &str,
        depth: usize,
        name: OsString,
        entry: fs::DirEntry,
    ) -> Result<()> {
        if self.entries_seen >= self.entries_limit {
            self.stop = true;
            self.snapshot.truncated = true;
            self.snapshot.diagnostics.push(Diagnostic::warning(
                "discovery.entry_limit_reached",
                format!(
                    "filesystem entry guard ({}) reached; discovery stopped",
                    self.entries_limit
                ),
            ));
            return Ok(());
        }
        self.entries_seen += 1;

        let absolute = entry.path();
        let metadata = match fs::symlink_metadata(&absolute) {
            Ok(metadata) => metadata,
            Err(err) => {
                let lossy = lossy_relative_path(relative_dir, &name);
                let reason = if err.kind() == io::ErrorKind::PermissionDenied {
                    SkipReason::PermissionDenied
                } else {
                    SkipReason::Unreadable
                };
                self.snapshot.skipped.push(SkippedEntry {
                    path: lossy.clone(),
                    kind: SkippedEntryKind::File,
                    reason,
                });
                self.snapshot.diagnostics.push(
                    Diagnostic::error(
                        "discovery.entry_unreadable",
                        format!(
                            "filesystem entry metadata could not be read ({:?}); skipped",
                            err.kind()
                        ),
                    )
                    .with_context(lossy),
                );
                return Ok(());
            }
        };

        let name_str = match name.to_str() {
            Some(value) if is_safe_component(value) => value.to_string(),
            _ => {
                let lossy = lossy_relative_path(relative_dir, &name);
                let kind = metadata_kind(&metadata);
                self.snapshot.skipped.push(SkippedEntry {
                    path: lossy.clone(),
                    kind,
                    reason: SkipReason::InvalidName,
                });
                self.snapshot.diagnostics.push(
                    Diagnostic::warning(
                        "discovery.invalid_name",
                        "file name is not valid UTF-8 or is not a safe path component; skipped",
                    )
                    .with_context(lossy),
                );
                return Ok(());
            }
        };
        let relative = join_relative(relative_dir, &name_str);
        let file_type = metadata.file_type();

        if file_type.is_symlink() {
            self.snapshot.skipped.push(SkippedEntry {
                path: relative.clone(),
                kind: SkippedEntryKind::Symlink,
                reason: SkipReason::Symlink,
            });
            self.snapshot.diagnostics.push(
                Diagnostic::warning(
                    "discovery.symlink_skipped",
                    "symbolic link skipped; symlinks are never followed",
                )
                .with_context(relative),
            );
            return Ok(());
        }

        if file_type.is_dir() {
            if self.is_excluded_directory(&relative, &name_str) {
                self.snapshot.excluded_directories += 1;
                return Ok(());
            }
            if depth >= self.limits.max_depth {
                self.snapshot.truncated = true;
                self.snapshot.skipped.push(SkippedEntry {
                    path: relative.clone(),
                    kind: SkippedEntryKind::Directory,
                    reason: SkipReason::DepthLimit,
                });
                self.snapshot.diagnostics.push(
                    Diagnostic::warning(
                        "discovery.max_depth_exceeded",
                        format!(
                            "directory exceeds configured max_depth ({}); subtree skipped",
                            self.limits.max_depth
                        ),
                    )
                    .with_context(relative),
                );
                return Ok(());
            }
            if !directory_has_access_bits(&metadata) {
                self.snapshot.skipped.push(SkippedEntry {
                    path: relative.clone(),
                    kind: SkippedEntryKind::Directory,
                    reason: SkipReason::PermissionDenied,
                });
                self.snapshot.diagnostics.push(
                    Diagnostic::error(
                        "discovery.permission_denied",
                        "directory is not readable and traversable (permission bits); subtree skipped",
                    )
                    .with_context(relative),
                );
                return Ok(());
            }
            queue.push_back((relative, absolute, depth + 1));
            return Ok(());
        }

        if file_type.is_file() {
            self.handle_file(relative, absolute, &metadata)?;
            return Ok(());
        }

        self.snapshot.skipped.push(SkippedEntry {
            path: relative.clone(),
            kind: SkippedEntryKind::Other,
            reason: SkipReason::SpecialFile,
        });
        self.snapshot.diagnostics.push(
            Diagnostic::warning(
                "discovery.special_file_skipped",
                "special file skipped; only regular files are opened",
            )
            .with_context(relative),
        );
        Ok(())
    }

    fn handle_file(
        &mut self,
        relative: String,
        absolute: PathBuf,
        metadata: &fs::Metadata,
    ) -> Result<()> {
        if self.exclude_globs.is_match(&relative) {
            self.snapshot.excluded_files += 1;
            return Ok(());
        }
        if self.candidate_files >= self.limits.max_files {
            self.snapshot.truncated = true;
            self.stop = true;
            self.snapshot.diagnostics.push(Diagnostic::warning(
                "discovery.max_files_exceeded",
                format!(
                    "configured max_files ({}) reached; discovery stopped",
                    self.limits.max_files
                ),
            ));
            return Ok(());
        }
        self.candidate_files += 1;
        self.checkpoint()?;

        if !file_has_read_bits(metadata) {
            self.snapshot.skipped.push(SkippedEntry {
                path: relative.clone(),
                kind: SkippedEntryKind::File,
                reason: SkipReason::PermissionDenied,
            });
            self.snapshot.diagnostics.push(
                Diagnostic::error(
                    "discovery.permission_denied",
                    "file is not readable (permission bits); skipped",
                )
                .with_context(relative),
            );
            return Ok(());
        }

        let reported_size = metadata.len();
        if reported_size > self.limits.max_file_size_bytes {
            self.skip_oversized_file(&relative);
            return Ok(());
        }
        let remaining = self
            .limits
            .max_total_bytes
            .saturating_sub(self.snapshot.total_bytes);
        if reported_size > remaining {
            self.skip_budget_file(&relative);
            return Ok(());
        }

        let expected = self.root.join(&relative);
        let canonical = match fs::canonicalize(&absolute) {
            Ok(path) => path,
            Err(err) => {
                self.skip_unreadable_file(&relative, &err);
                return Ok(());
            }
        };
        if canonical != expected || !canonical.starts_with(&self.root) {
            self.snapshot.skipped.push(SkippedEntry {
                path: relative.clone(),
                kind: SkippedEntryKind::File,
                reason: SkipReason::UnsafePath,
            });
            self.snapshot.diagnostics.push(
                Diagnostic::error(
                    "discovery.path_escape",
                    "path resolution changed or escaped the scan root; skipped",
                )
                .with_context(relative),
            );
            return Ok(());
        }

        let file = match OpenOptions::new().read(true).open(&canonical) {
            Ok(file) => file,
            Err(err) => {
                self.skip_unreadable_file(&relative, &err);
                return Ok(());
            }
        };

        let read_limit = self.limits.max_file_size_bytes.min(
            self.limits
                .max_total_bytes
                .saturating_sub(self.snapshot.total_bytes),
        );
        let mut bytes = Vec::new();
        if let Err(err) = file
            .take(read_limit.saturating_add(1))
            .read_to_end(&mut bytes)
        {
            self.skip_unreadable_file(&relative, &err);
            return Ok(());
        }
        let actual_size = bytes.len() as u64;
        if actual_size > self.limits.max_file_size_bytes {
            self.skip_oversized_file(&relative);
            return Ok(());
        }
        if actual_size > remaining {
            self.skip_budget_file(&relative);
            return Ok(());
        }
        if bytes.contains(&0) {
            self.skip_binary_file(relative);
            return Ok(());
        }
        let content = match String::from_utf8(bytes) {
            Ok(content) => content,
            Err(_) => {
                self.skip_binary_file(relative);
                return Ok(());
            }
        };

        let classification = classify_file(&relative);
        self.snapshot.total_bytes += actual_size;
        match classification.kind {
            DiscoveredFileKind::Manifest => self.snapshot.manifests.push(relative.clone()),
            DiscoveredFileKind::Lockfile => self.snapshot.lockfiles.push(relative.clone()),
            DiscoveredFileKind::UnsupportedSource
            | DiscoveredFileKind::UnsupportedManifest
            | DiscoveredFileKind::UnsupportedLockfile => {
                self.snapshot.unsupported.push(relative.clone())
            }
            DiscoveredFileKind::Source | DiscoveredFileKind::OtherText => {}
        }
        self.snapshot.files.push(SourceFile {
            relative_path: relative,
            content,
            size_bytes: actual_size,
            kind: classification.kind,
            language: classification.language,
            ecosystem: classification.ecosystem,
        });
        Ok(())
    }

    fn skip_binary_file(&mut self, relative: String) {
        self.snapshot.skipped.push(SkippedEntry {
            path: relative,
            kind: SkippedEntryKind::File,
            reason: SkipReason::Binary,
        });
    }

    fn skip_oversized_file(&mut self, relative: &str) {
        self.snapshot.truncated = true;
        self.snapshot.skipped.push(SkippedEntry {
            path: relative.to_string(),
            kind: SkippedEntryKind::File,
            reason: SkipReason::TooLarge,
        });
        self.snapshot.diagnostics.push(
            Diagnostic::warning(
                "discovery.file_too_large",
                format!(
                    "file exceeds configured max_file_size_bytes ({}); skipped",
                    self.limits.max_file_size_bytes
                ),
            )
            .with_context(relative),
        );
    }

    fn skip_budget_file(&mut self, relative: &str) {
        self.snapshot.truncated = true;
        self.snapshot.skipped.push(SkippedEntry {
            path: relative.to_string(),
            kind: SkippedEntryKind::File,
            reason: SkipReason::TotalBytesLimit,
        });
        self.snapshot.diagnostics.push(
            Diagnostic::warning(
                "discovery.max_total_bytes_exceeded",
                format!(
                    "file would exceed configured max_total_bytes ({}); skipped",
                    self.limits.max_total_bytes
                ),
            )
            .with_context(relative),
        );
    }

    fn skip_unreadable_file(&mut self, relative: &str, err: &io::Error) {
        let reason = if err.kind() == io::ErrorKind::PermissionDenied {
            SkipReason::PermissionDenied
        } else {
            SkipReason::Unreadable
        };
        self.snapshot.skipped.push(SkippedEntry {
            path: relative.to_string(),
            kind: SkippedEntryKind::File,
            reason,
        });
        self.snapshot.diagnostics.push(
            Diagnostic::error(
                "discovery.file_unreadable",
                format!("file could not be read ({:?}); skipped", err.kind()),
            )
            .with_context(relative),
        );
    }

    fn record_directory_error(&mut self, relative: &str, err: &io::Error) {
        let reason = if err.kind() == io::ErrorKind::PermissionDenied {
            SkipReason::PermissionDenied
        } else {
            SkipReason::Unreadable
        };
        self.snapshot.skipped.push(SkippedEntry {
            path: relative.to_string(),
            kind: SkippedEntryKind::Directory,
            reason,
        });
        self.snapshot.diagnostics.push(
            Diagnostic::error(
                if reason == SkipReason::PermissionDenied {
                    "discovery.permission_denied"
                } else {
                    "discovery.directory_unreadable"
                },
                format!(
                    "directory could not be read ({:?}); subtree skipped",
                    err.kind()
                ),
            )
            .with_context(relative),
        );
    }

    fn is_excluded_directory(&self, relative: &str, name: &str) -> bool {
        self.config.scan.exclude_directories.iter().any(|pattern| {
            let normalized = pattern.trim_matches('/');
            if normalized.contains('/') {
                relative == normalized
                    || relative
                        .strip_prefix(normalized)
                        .is_some_and(|rest| rest.starts_with('/'))
            } else {
                name == normalized
            }
        })
    }
}

fn root_read_error(path: &Path, err: &io::Error) -> RssError {
    match err.kind() {
        io::ErrorKind::PermissionDenied => RssError::UnsafePath(format!(
            "permission denied while reading repository directory '{}'",
            path.display()
        )),
        kind => RssError::UnsafePath(format!(
            "repository directory '{}' could not be read ({kind:?})",
            path.display()
        )),
    }
}

fn join_relative(relative_dir: &str, name: &str) -> String {
    if relative_dir.is_empty() {
        name.to_string()
    } else {
        format!("{relative_dir}/{name}")
    }
}

fn lossy_relative_path(relative_dir: &str, name: &OsString) -> String {
    let lossy = name.to_string_lossy();
    join_relative(relative_dir, &lossy)
}

fn is_safe_component(name: &str) -> bool {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\\') {
        return false;
    }
    if name.contains('\0') {
        return false;
    }
    let mut components = Path::new(name).components();
    matches!(
        (components.next(), components.next()),
        (Some(Component::Normal(_)), None)
    )
}

fn metadata_kind(metadata: &fs::Metadata) -> SkippedEntryKind {
    let kind = metadata.file_type();
    if kind.is_symlink() {
        SkippedEntryKind::Symlink
    } else if kind.is_dir() {
        SkippedEntryKind::Directory
    } else if kind.is_file() {
        SkippedEntryKind::File
    } else {
        SkippedEntryKind::Other
    }
}

#[cfg(unix)]
fn directory_has_access_bits(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    let mode = metadata.permissions().mode();
    mode & 0o444 != 0 && mode & 0o111 != 0
}

#[cfg(not(unix))]
fn directory_has_access_bits(_metadata: &fs::Metadata) -> bool {
    true
}

#[cfg(unix)]
fn file_has_read_bits(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o444 != 0
}

#[cfg(not(unix))]
fn file_has_read_bits(_metadata: &fs::Metadata) -> bool {
    true
}

fn build_exclude_globs(patterns: &[String]) -> Result<RegexSet> {
    let regexes: Vec<String> = patterns
        .iter()
        .map(|pattern| glob_to_regex(pattern))
        .collect();
    RegexSet::new(regexes)
        .map_err(|err| RssError::Config(format!("invalid scan.exclude_globs pattern: {err}")))
}

/// Translate a path glob (`*`, `?`, `**`) into an anchored regular expression.
///
/// `*` and `?` never cross `/`; `**` crosses directory boundaries. A `**/`
/// segment is optional, so `**/*.rs` also matches files at the repository root.
pub fn glob_to_regex(pattern: &str) -> String {
    let chars: Vec<char> = pattern.chars().collect();
    let mut regex = String::from("^");
    let mut index = 0;
    while index < chars.len() {
        match chars[index] {
            '*' => {
                if chars.get(index + 1) == Some(&'*') {
                    index += 2;
                    if chars.get(index) == Some(&'/') {
                        regex.push_str("(?:.*/)?");
                        index += 1;
                    } else {
                        regex.push_str(".*");
                    }
                    continue;
                }
                regex.push_str("[^/]*");
            }
            '?' => regex.push_str("[^/]"),
            character => regex.push_str(&regex::escape(&character.to_string())),
        }
        index += 1;
    }
    regex.push('$');
    regex
}

struct Classification {
    kind: DiscoveredFileKind,
    language: Option<String>,
    ecosystem: Option<String>,
}

fn classify_file(relative_path: &str) -> Classification {
    let base = relative_path.rsplit('/').next().unwrap_or(relative_path);

    let manifest_or_lock = match base {
        "Cargo.toml" => Some((DiscoveredFileKind::Manifest, Some("cargo"))),
        "Cargo.lock" => Some((DiscoveredFileKind::Lockfile, Some("cargo"))),
        "package.json" => Some((DiscoveredFileKind::Manifest, Some("npm"))),
        "package-lock.json" | "npm-shrinkwrap.json" => {
            Some((DiscoveredFileKind::Lockfile, Some("npm")))
        }
        "yarn.lock" | "pnpm-lock.yaml" | "bun.lock" | "bun.lockb" => {
            Some((DiscoveredFileKind::UnsupportedLockfile, Some("npm")))
        }
        "go.mod" => Some((DiscoveredFileKind::UnsupportedManifest, Some("go"))),
        "go.sum" => Some((DiscoveredFileKind::UnsupportedLockfile, Some("go"))),
        "pom.xml" => Some((DiscoveredFileKind::UnsupportedManifest, Some("maven"))),
        "build.gradle" | "build.gradle.kts" => {
            Some((DiscoveredFileKind::UnsupportedManifest, Some("gradle")))
        }
        "gradle.lockfile" => Some((DiscoveredFileKind::UnsupportedLockfile, Some("gradle"))),
        "Gemfile" => Some((DiscoveredFileKind::UnsupportedManifest, Some("rubygems"))),
        "Gemfile.lock" => Some((DiscoveredFileKind::UnsupportedLockfile, Some("rubygems"))),
        "composer.json" => Some((DiscoveredFileKind::UnsupportedManifest, Some("composer"))),
        "composer.lock" => Some((DiscoveredFileKind::UnsupportedLockfile, Some("composer"))),
        "requirements.txt" | "pyproject.toml" | "setup.py" | "setup.cfg" | "Pipfile" => {
            Some((DiscoveredFileKind::UnsupportedManifest, Some("pypi")))
        }
        "poetry.lock" | "Pipfile.lock" => {
            Some((DiscoveredFileKind::UnsupportedLockfile, Some("pypi")))
        }
        "Package.swift" => Some((DiscoveredFileKind::UnsupportedManifest, Some("swift"))),
        "Package.resolved" => Some((DiscoveredFileKind::UnsupportedLockfile, Some("swift"))),
        "mix.exs" => Some((DiscoveredFileKind::UnsupportedManifest, Some("hex"))),
        "mix.lock" => Some((DiscoveredFileKind::UnsupportedLockfile, Some("hex"))),
        "pubspec.yaml" => Some((DiscoveredFileKind::UnsupportedManifest, Some("pub"))),
        "pubspec.lock" => Some((DiscoveredFileKind::UnsupportedLockfile, Some("pub"))),
        "packages.lock.json" => Some((DiscoveredFileKind::UnsupportedLockfile, Some("nuget"))),
        _ if base.ends_with(".csproj")
            || base.ends_with(".fsproj")
            || base.ends_with(".vbproj") =>
        {
            Some((DiscoveredFileKind::UnsupportedManifest, Some("nuget")))
        }
        _ => None,
    };
    if let Some((kind, ecosystem)) = manifest_or_lock {
        return Classification {
            kind,
            language: None,
            ecosystem: ecosystem.map(str::to_string),
        };
    }

    let extension = lower_extension(base);
    let supported = match extension.as_deref() {
        Some("rs") => Some("rust"),
        Some("js" | "jsx" | "mjs" | "cjs") => Some("javascript"),
        Some("ts" | "tsx") => Some("typescript"),
        Some("py") => Some("python"),
        _ => None,
    };
    if let Some(language) = supported {
        return Classification {
            kind: DiscoveredFileKind::Source,
            language: Some(language.to_string()),
            ecosystem: None,
        };
    }

    let unsupported = match extension.as_deref() {
        Some("go") => Some("go"),
        Some("java") => Some("java"),
        Some("kt" | "kts") => Some("kotlin"),
        Some("c" | "h") => Some("c"),
        Some("cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx") => Some("cpp"),
        Some("cs") => Some("csharp"),
        Some("rb") => Some("ruby"),
        Some("php") => Some("php"),
        Some("swift") => Some("swift"),
        Some("scala") => Some("scala"),
        Some("sh" | "bash" | "zsh") => Some("shell"),
        Some("lua") => Some("lua"),
        Some("pl" | "pm") => Some("perl"),
        Some("dart") => Some("dart"),
        Some("ex" | "exs") => Some("elixir"),
        Some("hs") => Some("haskell"),
        Some("r") => Some("r"),
        Some("sql") => Some("sql"),
        Some("vue") => Some("vue"),
        Some("svelte") => Some("svelte"),
        Some("elm") => Some("elm"),
        Some("clj" | "cljs") => Some("clojure"),
        Some("groovy") => Some("groovy"),
        Some("zig") => Some("zig"),
        Some("nim") => Some("nim"),
        _ => None,
    };
    if let Some(language) = unsupported {
        return Classification {
            kind: DiscoveredFileKind::UnsupportedSource,
            language: Some(language.to_string()),
            ecosystem: None,
        };
    }

    Classification {
        kind: DiscoveredFileKind::OtherText,
        language: None,
        ecosystem: None,
    }
}

fn lower_extension(base: &str) -> Option<String> {
    let (stem, extension) = base.rsplit_once('.')?;
    if stem.is_empty() || extension.is_empty() {
        return None;
    }
    Some(extension.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorCategory;
    use std::fs;
    use std::path::Path;

    fn write_file(root: &Path, relative: &str, content: &str) {
        let path = root.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    fn clean_repo() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        write_file(dir.path(), "Cargo.toml", "[package]\nname = \"fixture\"\n");
        write_file(dir.path(), "Cargo.lock", "version = 3\n");
        write_file(dir.path(), "src/main.rs", "fn main() {}\n");
        write_file(dir.path(), "web/app.ts", "const value = 1;\n");
        write_file(dir.path(), "tools/script.py", "print('ok')\n");
        write_file(dir.path(), "package.json", "{}\n");
        write_file(dir.path(), "package-lock.json", "{}\n");
        write_file(dir.path(), "README.md", "# Fixture\n");
        write_file(dir.path(), ".env", "EXAMPLE=value\n");
        write_file(dir.path(), "service/main.go", "package main\n");
        write_file(dir.path(), "yarn.lock", "# yarn lockfile v1\n");
        write_file(dir.path(), "target/ignored.rs", "fn hidden() {}\n");
        write_file(
            dir.path(),
            "node_modules/pkg/index.js",
            "module.exports = {};\n",
        );
        write_file(dir.path(), "debug.log", "ignored log\n");
        write_file(dir.path(), "src/generated/gen.rs", "fn gen() {}\n");
        write_file(dir.path(), "assets/logo.bin", "\0binary");
        dir
    }

    #[test]
    fn discovers_clean_repository_and_classifies_files() {
        let dir = clean_repo();
        let mut config = Config::default();
        config.scan.exclude_globs = vec!["*.log".into(), "**/generated/**".into()];

        let snapshot = discover_repository(dir.path(), &config).unwrap();
        let canonical_root = dir.path().canonicalize().unwrap();
        assert_eq!(snapshot.root, canonical_root);
        assert!(!snapshot.truncated);

        let paths: Vec<&str> = snapshot
            .files
            .iter()
            .map(|file| file.relative_path.as_str())
            .collect();
        assert_eq!(
            paths,
            vec![
                ".env",
                "Cargo.lock",
                "Cargo.toml",
                "README.md",
                "package-lock.json",
                "package.json",
                "service/main.go",
                "src/main.rs",
                "tools/script.py",
                "web/app.ts",
                "yarn.lock",
            ]
        );
        assert_eq!(snapshot.manifests, vec!["Cargo.toml", "package.json"]);
        assert_eq!(snapshot.lockfiles, vec!["Cargo.lock", "package-lock.json"]);
        assert_eq!(snapshot.unsupported, vec!["service/main.go", "yarn.lock"]);
        assert_eq!(snapshot.excluded_directories, 2);
        assert_eq!(snapshot.excluded_files, 2);

        let main_rs = snapshot.file("src/main.rs").unwrap();
        assert_eq!(main_rs.kind, DiscoveredFileKind::Source);
        assert_eq!(main_rs.language.as_deref(), Some("rust"));
        assert!(main_rs.is_supported_source());
        let go = snapshot.file("service/main.go").unwrap();
        assert_eq!(go.kind, DiscoveredFileKind::UnsupportedSource);
        assert_eq!(go.language.as_deref(), Some("go"));
        let yarn = snapshot.file("yarn.lock").unwrap();
        assert_eq!(yarn.kind, DiscoveredFileKind::UnsupportedLockfile);
        assert_eq!(yarn.ecosystem.as_deref(), Some("npm"));
        let env = snapshot.file(".env").unwrap();
        assert_eq!(env.kind, DiscoveredFileKind::OtherText);
        let cargo = snapshot.file("Cargo.toml").unwrap();
        assert_eq!(cargo.kind, DiscoveredFileKind::Manifest);
        assert_eq!(cargo.ecosystem.as_deref(), Some("cargo"));

        assert_eq!(
            snapshot.skipped,
            vec![SkippedEntry {
                path: "assets/logo.bin".into(),
                kind: SkippedEntryKind::File,
                reason: SkipReason::Binary,
            }]
        );
        assert_eq!(snapshot.total_bytes, snapshot.loaded_bytes());
        assert!(snapshot
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "discovery.unsupported_files"));
        assert!(snapshot
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "discovery.binary_files_skipped"));

        let report = DiscoveryReport::from_snapshot(&snapshot);
        assert_eq!(report.schema_version, SCHEMA_VERSION);
        assert_eq!(report.summary.total_files, 11);
        assert_eq!(report.summary.supported_source_files, 3);
        assert_eq!(report.summary.unsupported_source_files, 1);
        assert_eq!(report.summary.manifests, 2);
        assert_eq!(report.summary.lockfiles, 2);
        assert_eq!(report.summary.unsupported_lockfiles, 1);
        assert_eq!(report.summary.other_text_files, 2);
        assert_eq!(report.summary.unsupported_files, 2);
        assert_eq!(report.summary.binary_files, 1);
        assert_eq!(report.summary.skipped_entries, 1);
        assert_eq!(report.summary.excluded_directories, 2);
        assert_eq!(report.summary.excluded_files, 2);
        assert_eq!(report.languages.get("rust"), Some(&1));
        assert_eq!(report.languages.get("typescript"), Some(&1));
        assert_eq!(report.languages.get("python"), Some(&1));
        assert_eq!(report.languages.get("go"), Some(&1));
        assert_eq!(report.unsupported.len(), 2);
        assert!(report
            .unsupported
            .iter()
            .any(|entry| entry.path == "service/main.go" && entry.reason.contains("unsupported")));
        assert!(!report.limitations.is_empty());

        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains("fn main"));
        assert!(!json.contains("EXAMPLE=value"));
        let parsed: DiscoveryReport = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.summary, report.summary);
        assert_eq!(parsed.files.len(), report.files.len());

        let second = discover_repository(dir.path(), &config).unwrap();
        assert_eq!(
            snapshot
                .files
                .iter()
                .map(|file| file.relative_path.as_str())
                .collect::<Vec<_>>(),
            second
                .files
                .iter()
                .map(|file| file.relative_path.as_str())
                .collect::<Vec<_>>()
        );
        let first_report = DiscoveryReport::from_snapshot(&snapshot);
        let second_report = DiscoveryReport::from_snapshot(&second);
        assert_eq!(first_report.summary, second_report.summary);
        assert_eq!(first_report.files, second_report.files);
        assert_eq!(first_report.manifests, second_report.manifests);
        assert_eq!(first_report.lockfiles, second_report.lockfiles);
    }

    #[test]
    fn enforces_max_files() {
        let dir = tempfile::tempdir().unwrap();
        write_file(dir.path(), "a.rs", "fn a() {}\n");
        write_file(dir.path(), "b.rs", "fn b() {}\n");
        write_file(dir.path(), "c.rs", "fn c() {}\n");
        let mut config = Config::default();
        config.scan.max_files = 2;

        let snapshot = discover_repository(dir.path(), &config).unwrap();
        assert!(snapshot.truncated);
        assert_eq!(
            snapshot
                .files
                .iter()
                .map(|file| file.relative_path.as_str())
                .collect::<Vec<_>>(),
            vec!["a.rs", "b.rs"]
        );
        assert!(snapshot
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "discovery.max_files_exceeded"));
    }

    #[test]
    fn enforces_file_size_and_total_bytes_limits() {
        let dir = tempfile::tempdir().unwrap();
        write_file(dir.path(), "a.rs", "0123456789");
        write_file(dir.path(), "b.rs", "12345");
        write_file(dir.path(), "c.rs", "1234");
        let mut config = Config::default();
        config.scan.max_file_size_bytes = 8;
        config.scan.max_total_bytes = 8;

        let snapshot = discover_repository(dir.path(), &config).unwrap();
        assert!(snapshot.truncated);
        assert_eq!(snapshot.files.len(), 1);
        assert_eq!(snapshot.files[0].relative_path, "b.rs");
        assert_eq!(snapshot.total_bytes, 5);
        assert!(snapshot.skipped.contains(&SkippedEntry {
            path: "a.rs".into(),
            kind: SkippedEntryKind::File,
            reason: SkipReason::TooLarge,
        }));
        assert!(snapshot.skipped.contains(&SkippedEntry {
            path: "c.rs".into(),
            kind: SkippedEntryKind::File,
            reason: SkipReason::TotalBytesLimit,
        }));
        assert!(snapshot
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "discovery.file_too_large"));
        assert!(snapshot
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "discovery.max_total_bytes_exceeded"));
    }

    #[test]
    fn enforces_max_depth() {
        let dir = tempfile::tempdir().unwrap();
        write_file(dir.path(), "root.rs", "fn root() {}\n");
        write_file(dir.path(), "a/b/c.rs", "fn deep() {}\n");
        let mut config = Config::default();
        config.scan.max_depth = 1;

        let snapshot = discover_repository(dir.path(), &config).unwrap();
        assert!(snapshot.truncated);
        assert_eq!(snapshot.files.len(), 1);
        assert_eq!(snapshot.files[0].relative_path, "root.rs");
        assert!(snapshot.skipped.contains(&SkippedEntry {
            path: "a/b".into(),
            kind: SkippedEntryKind::Directory,
            reason: SkipReason::DepthLimit,
        }));
        assert!(snapshot
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "discovery.max_depth_exceeded"));
    }

    #[cfg(unix)]
    #[test]
    fn entry_guard_bounds_non_regular_entries() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        for index in 0..300 {
            symlink(
                dir.path().join("missing-target"),
                dir.path().join(format!("link-{index:03}.rs")),
            )
            .unwrap();
        }
        let mut config = Config::default();
        config.scan.max_files = 1;

        let snapshot = discover_repository(dir.path(), &config).unwrap();
        assert!(snapshot.truncated);
        assert!(snapshot.files.is_empty());
        assert_eq!(snapshot.skipped.len(), 256);
        assert!(snapshot
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "discovery.entry_limit_reached"));
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_inside_repository_are_never_followed() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        write_file(outside.path(), "secret.rs", "fn outside_secret() {}\n");
        write_file(root.path(), "good.rs", "fn good() {}\n");
        symlink(
            outside.path().join("secret.rs"),
            root.path().join("link.rs"),
        )
        .unwrap();
        symlink(outside.path(), root.path().join("linked_dir")).unwrap();

        let snapshot = discover_repository(root.path(), &Config::default()).unwrap();
        let paths: Vec<&str> = snapshot
            .files
            .iter()
            .map(|file| file.relative_path.as_str())
            .collect();
        assert_eq!(paths, vec!["good.rs"]);
        assert!(snapshot.skipped.contains(&SkippedEntry {
            path: "link.rs".into(),
            kind: SkippedEntryKind::Symlink,
            reason: SkipReason::Symlink,
        }));
        assert!(snapshot.skipped.contains(&SkippedEntry {
            path: "linked_dir".into(),
            kind: SkippedEntryKind::Symlink,
            reason: SkipReason::Symlink,
        }));
        let report_json =
            serde_json::to_string(&DiscoveryReport::from_snapshot(&snapshot)).unwrap();
        assert!(!report_json.contains("outside_secret"));
        assert!(!report_json.contains("secret.rs"));
        assert!(snapshot
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "discovery.symlink_skipped"));
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_permissions_and_special_files_are_reported() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixDatagram;

        let dir = tempfile::tempdir().unwrap();
        write_file(dir.path(), "ok.rs", "fn ok() {}\n");
        write_file(dir.path(), "locked.rs", "fn locked() {}\n");
        write_file(dir.path(), "secret/inside.rs", "fn inside() {}\n");
        fs::set_permissions(
            dir.path().join("locked.rs"),
            fs::Permissions::from_mode(0o000),
        )
        .unwrap();
        fs::set_permissions(dir.path().join("secret"), fs::Permissions::from_mode(0o000)).unwrap();
        let socket_path = dir.path().join("sock");
        let socket = UnixDatagram::bind(&socket_path).unwrap();

        let snapshot = discover_repository(dir.path(), &Config::default()).unwrap();
        assert_eq!(snapshot.files.len(), 1);
        assert_eq!(snapshot.files[0].relative_path, "ok.rs");
        assert!(snapshot.skipped.contains(&SkippedEntry {
            path: "locked.rs".into(),
            kind: SkippedEntryKind::File,
            reason: SkipReason::PermissionDenied,
        }));
        assert!(snapshot.skipped.contains(&SkippedEntry {
            path: "secret".into(),
            kind: SkippedEntryKind::Directory,
            reason: SkipReason::PermissionDenied,
        }));
        assert!(snapshot.skipped.contains(&SkippedEntry {
            path: "sock".into(),
            kind: SkippedEntryKind::Other,
            reason: SkipReason::SpecialFile,
        }));
        assert!(snapshot.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == "discovery.permission_denied"
                && diagnostic.message.contains("directory")
        }));
        assert!(snapshot.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == "discovery.permission_denied" && diagnostic.message.contains("file")
        }));
        assert!(snapshot
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "discovery.special_file_skipped"));

        drop(socket);
        fs::set_permissions(
            dir.path().join("locked.rs"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        fs::set_permissions(dir.path().join("secret"), fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn rejects_unreadable_root_directory() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        write_file(dir.path(), "a.rs", "fn a() {}\n");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o000)).unwrap();
        let error = discover_repository(dir.path(), &Config::default()).unwrap_err();
        assert_eq!(error.category(), ErrorCategory::UnsafePath);
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn validates_paths_cancellation_and_configuration() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing");
        let error = discover_repository(&missing, &Config::default()).unwrap_err();
        assert_eq!(error.category(), ErrorCategory::NotFound);

        let file = dir.path().join("file.rs");
        fs::write(&file, "fn main() {}\n").unwrap();
        let error = discover_repository(&file, &Config::default()).unwrap_err();
        assert_eq!(error.category(), ErrorCategory::UnsafePath);

        let token = CancellationToken::new();
        token.cancel();
        let error = discover_repository_with_cancellation(dir.path(), &Config::default(), token)
            .unwrap_err();
        assert!(matches!(error, RssError::Cancelled));

        let mut bad = Config::default();
        bad.scan.max_files = 0;
        let error = discover_repository(dir.path(), &bad).unwrap_err();
        assert_eq!(error.category(), ErrorCategory::Configuration);
    }

    #[test]
    fn discovery_report_redacts_secret_like_filenames() {
        let dir = tempfile::tempdir().unwrap();
        write_file(
            dir.path(),
            "AKIAIOSFODNN7EXAMPLE.rs",
            "fn leaky_name() {}\n",
        );
        let snapshot = discover_repository(dir.path(), &Config::default()).unwrap();
        let report = DiscoveryReport::from_snapshot(&snapshot);
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(json.contains("[REDACTED:aws_access_key:"));
        assert!(report
            .diagnostics
            .iter()
            .all(|diagnostic| { !diagnostic.message.contains("AKIAIOSFODNN7EXAMPLE") }));
    }

    #[test]
    fn glob_matching_is_segment_aware_and_deterministic() {
        let cases = [
            ("*.rs", "main.rs", true),
            ("*.rs", "src/main.rs", false),
            ("**/*.rs", "main.rs", true),
            ("**/*.rs", "src/deep/main.rs", true),
            ("src/**", "src/main.rs", true),
            ("src/**", "src/deep/main.rs", true),
            ("src/**", "other/main.rs", false),
            ("a/**/b.rs", "a/b.rs", true),
            ("a/**/b.rs", "a/x/y/b.rs", true),
            ("file?.txt", "file1.txt", true),
            ("file?.txt", "file12.txt", false),
            ("vendor/*", "vendor/x/y.rs", false),
            ("*.log", "debug.log", true),
        ];
        let patterns: Vec<String> = cases
            .iter()
            .map(|(pattern, _, _)| pattern.to_string())
            .collect();
        let set = build_exclude_globs(&patterns).unwrap();
        for (pattern, path, expected) in cases {
            assert_eq!(
                build_exclude_globs(&[pattern.to_string()])
                    .unwrap()
                    .is_match(path),
                expected,
                "pattern {pattern} against {path}"
            );
        }
        assert!(set.is_match("debug.log"));
    }
}
