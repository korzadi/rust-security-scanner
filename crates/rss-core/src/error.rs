//! Structured errors with stable machine-readable categories.

use serde::{Deserialize, Serialize};
use std::fmt;

use crate::exit_codes;

/// Stable error categories shared by the CLI, API, agent and MCP layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCategory {
    Configuration,
    InvalidInput,
    UnsafePath,
    LimitExceeded,
    Cancelled,
    Timeout,
    NotFound,
    Unauthorized,
    Forbidden,
    Conflict,
    Network,
    Storage,
    Engine,
    Serialization,
    Io,
    Internal,
}

impl ErrorCategory {
    /// Stable snake_case code for machine-readable errors.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Configuration => "configuration_error",
            Self::InvalidInput => "invalid_input",
            Self::UnsafePath => "unsafe_path",
            Self::LimitExceeded => "limit_exceeded",
            Self::Cancelled => "cancelled",
            Self::Timeout => "timeout",
            Self::NotFound => "not_found",
            Self::Unauthorized => "unauthorized",
            Self::Forbidden => "forbidden",
            Self::Conflict => "conflict",
            Self::Network => "network_error",
            Self::Storage => "storage_error",
            Self::Engine => "engine_error",
            Self::Serialization => "serialization_error",
            Self::Io => "io_error",
            Self::Internal => "internal_error",
        }
    }

    /// CLI exit code associated with this category.
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::Configuration | Self::InvalidInput | Self::UnsafePath | Self::NotFound => {
                exit_codes::EXIT_USAGE_OR_CONFIG
            }
            Self::Unauthorized | Self::Forbidden => exit_codes::EXIT_USAGE_OR_CONFIG,
            Self::LimitExceeded
            | Self::Cancelled
            | Self::Timeout
            | Self::Conflict
            | Self::Network
            | Self::Storage
            | Self::Engine
            | Self::Serialization
            | Self::Io
            | Self::Internal => exit_codes::EXIT_SCAN_ERROR,
        }
    }
}

impl fmt::Display for ErrorCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

/// Top-level error type used across RSS crates.
#[derive(Debug, thiserror::Error)]
pub enum RssError {
    #[error("configuration error: {0}")]
    Config(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("unsafe path: {0}")]
    UnsafePath(String),
    #[error("resource limit exceeded: {0}")]
    LimitExceeded(String),
    #[error("scan cancelled")]
    Cancelled,
    #[error("operation timed out: {0}")]
    Timeout(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("network error: {0}")]
    Network(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("engine error ({engine}): {message}")]
    Engine { engine: String, message: String },
    #[error("serialization error: {0}")]
    Serialization(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("internal error: {0}")]
    Internal(String),
}

/// Convenience result alias.
pub type Result<T> = std::result::Result<T, RssError>;

impl RssError {
    /// Classify the error for stable machine-readable handling.
    pub fn category(&self) -> ErrorCategory {
        match self {
            Self::Config(_) => ErrorCategory::Configuration,
            Self::InvalidInput(_) => ErrorCategory::InvalidInput,
            Self::UnsafePath(_) => ErrorCategory::UnsafePath,
            Self::LimitExceeded(_) => ErrorCategory::LimitExceeded,
            Self::Cancelled => ErrorCategory::Cancelled,
            Self::Timeout(_) => ErrorCategory::Timeout,
            Self::NotFound(_) => ErrorCategory::NotFound,
            Self::Unauthorized(_) => ErrorCategory::Unauthorized,
            Self::Forbidden(_) => ErrorCategory::Forbidden,
            Self::Conflict(_) => ErrorCategory::Conflict,
            Self::Network(_) => ErrorCategory::Network,
            Self::Storage(_) => ErrorCategory::Storage,
            Self::Engine { .. } => ErrorCategory::Engine,
            Self::Serialization(_) => ErrorCategory::Serialization,
            Self::Io(_) => ErrorCategory::Io,
            Self::Internal(_) => ErrorCategory::Internal,
        }
    }

    /// CLI exit code for this error.
    pub fn exit_code(&self) -> u8 {
        self.category().exit_code()
    }

    /// Sanitized message suitable for untrusted clients (API/MCP).
    ///
    /// Internal storage, I/O, serialization and engine details are not exposed.
    pub fn public_message(&self) -> String {
        match self {
            Self::Config(_) | Self::InvalidInput(_) | Self::UnsafePath(_) => self.to_string(),
            Self::LimitExceeded(_) => self.to_string(),
            Self::Cancelled => "operation was cancelled".to_string(),
            Self::Timeout(_) => "operation timed out".to_string(),
            Self::NotFound(_) => "resource not found".to_string(),
            Self::Unauthorized(_) => "authentication required or invalid".to_string(),
            Self::Forbidden(_) => "not permitted".to_string(),
            Self::Conflict(_) => "resource conflict".to_string(),
            Self::Network(_) => "network operation failed".to_string(),
            Self::Storage(_) => "storage operation failed".to_string(),
            Self::Engine { .. } => "analysis engine failed".to_string(),
            Self::Serialization(_) => "data serialization failed".to_string(),
            Self::Io(_) => "I/O operation failed".to_string(),
            Self::Internal(_) => "internal error".to_string(),
        }
    }
}

impl From<serde_json::Error> for RssError {
    fn from(value: serde_json::Error) -> Self {
        Self::Serialization(value.to_string())
    }
}

impl From<toml::de::Error> for RssError {
    fn from(value: toml::de::Error) -> Self {
        Self::Config(value.message().to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_categories_map_to_stable_exit_codes() {
        assert_eq!(RssError::Config("bad".into()).exit_code(), 2);
        assert_eq!(RssError::UnsafePath("escape".into()).exit_code(), 2);
        assert_eq!(RssError::Timeout("slow".into()).exit_code(), 3);
        assert_eq!(RssError::Cancelled.exit_code(), 3);
        assert_eq!(ErrorCategory::Unauthorized.exit_code(), 2);
    }

    #[test]
    fn public_messages_do_not_leak_internal_details() {
        let err = RssError::Storage("connection string postgres://user:pass@host failed".into());
        assert_eq!(err.public_message(), "storage operation failed");
        assert!(!err.public_message().contains("pass"));
        let err = RssError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "/secret/path denied",
        ));
        assert_eq!(err.public_message(), "I/O operation failed");
    }

    #[test]
    fn error_category_serializes_as_snake_case() {
        let json = serde_json::to_string(&ErrorCategory::LimitExceeded).unwrap();
        assert_eq!(json, "\"limit_exceeded\"");
        let back: ErrorCategory = serde_json::from_str(&json).unwrap();
        assert_eq!(back, ErrorCategory::LimitExceeded);
    }
}
