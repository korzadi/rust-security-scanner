//! Stable process exit codes used by the CLI and documented for CI.

/// Scan completed and the configured policy passed.
pub const EXIT_SUCCESS: u8 = 0;

/// Scan completed but findings met the configured failure policy.
pub const EXIT_POLICY_FAILURE: u8 = 1;

/// Invalid command line, configuration, path or target. Nothing was scanned.
pub const EXIT_USAGE_OR_CONFIG: u8 = 2;

/// Scan execution failed, was cancelled, or completed with operational errors.
pub const EXIT_SCAN_ERROR: u8 = 3;

/// Action was blocked by a safety/authorization policy before execution.
pub const EXIT_BLOCKED: u8 = 4;
