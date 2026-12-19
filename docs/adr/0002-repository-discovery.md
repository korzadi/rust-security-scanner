# ADR-0002: Bounded, Symlink-Safe Repository Discovery

## Context

Repository discovery processes untrusted directory trees that may contain
symlinks pointing outside the repository, path traversal attempts, special
files, binary assets, permission traps and resource-exhaustion patterns.
Discovery output is consumed by automation and humans, so results must be
deterministic, honest about coverage and free of raw secrets.

## Decision

- Canonicalize the user-supplied root once; a root symlink is resolved to its
  canonical directory. Every in-tree entry is inspected with
  `symlink_metadata`-equivalent checks and symlinks are never followed.
- Only regular files are opened. Directories are descended only within
  `scan.max_depth`; special files (FIFOs, sockets, devices) are skipped without
  opening.
- On Unix, require readable/traversable permission bits for directories and
  readable bits for files even when running as root; child entries lacking bits
  are skipped with error diagnostics, root lacking bits is rejected.
- Verify canonical root-relative paths before opening files and enforce bounded
  reads with `take(min(max_file_size, remaining_total) + 1)` plus post-read
  rechecks.
- Classify every admitted readable UTF-8 text file as supported source,
  manifest, lockfile, other text, or explicitly unsupported language/format.
  Store bounded text in `RepositorySnapshot` for engines, but never include
  contents in `DiscoveryReport`.
- Keep deterministic traversal and ordering (sorted directory entries and final
  path lists) and emit `DiscoveryReport` schema `1.0.0` with explicit
  limitations and diagnostics.
- Bound traversal with configured file/size/total/depth/timeout limits plus
  internal directory and entry guards. Any truncation or skipped coverage is
  reported in `truncated`, `skipped` and diagnostics.
- Apply centralized redaction to every report field; escape control characters
  in terminal text output; validate root paths and config before traversal.

## Alternatives considered

- `walkdir` with `follow_links(false)`: convenient, but adds a dependency and
  would still require custom handling for permission bits, bounded reads,
  classification, redaction and deterministic limits.
- External glob crate: unnecessary; the required path glob surface is small and
  covered by deterministic unit tests.
- Relying only on OS permission errors: when running elevated (container/root),
  mode-000 entries would still be readable; explicit bit checks provide
  predictable least-privilege behavior and testable permission handling.
- Loading file contents into output/report objects: rejected because discovery
  output would risk raw secret and source disclosure.

## Consequences

- Unsupported languages/formats are enumerated honestly and never treated as
  supported or implicitly clean; unsupported entries still exist in the bounded
  snapshot for future secret scanning, which will need its own coverage wording.
- Hard links and concurrent filesystem mutation are not detectable as symlink
  escapes with standard-library APIs; static symlink/path traversal is blocked
  and canonical-path checks defend against straightforward races. Capability
  handle-based traversal (openat2/cap-std) remains a Career 10 hardening option.
- Non-UTF-8 names, binary files and special files are skipped with explicit
  reasons, so discovery reports incomplete coverage rather than guessing.
- Schema changes to `DiscoveryReport` require versioning and compatibility tests.
