//! Bearer token extraction and validation for the RSS API.

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use axum::http::HeaderMap;
use rss_core::error::RssError;

/// Extract a bearer token from `Authorization`.
///
/// Tokens must be non-empty, at most 512 characters and contain no whitespace
/// or control characters. A missing or malformed header yields `Auth`.
pub fn bearer_token(headers: &HeaderMap) -> Result<String, RssError> {
    let value = headers
        .get(axum::http::header::AUTHORIZATION)
        .ok_or_else(|| RssError::Unauthorized("missing Authorization header".into()))?;
    let text = value
        .to_str()
        .map_err(|_| RssError::Unauthorized("invalid Authorization header".into()))?;
    let (scheme, token) = text
        .split_once(' ')
        .ok_or_else(|| RssError::Unauthorized("invalid Authorization header".into()))?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err(RssError::Unauthorized(
            "Authorization scheme must be Bearer".into(),
        ));
    }
    validate_token_text(token)?;
    Ok(token.to_string())
}

/// Hash a password with Argon2id and a random salt.
pub fn hash_password(password: &str) -> Result<String, RssError> {
    let salt_bytes = uuid::Uuid::new_v4();
    let salt = SaltString::encode_b64(salt_bytes.as_bytes())
        .map_err(|_| RssError::Internal("password salt generation failed".into()))?;
    let params = Params::new(19 * 1024, 2, 1, None)
        .map_err(|_| RssError::Internal("password hashing parameters are invalid".into()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    argon
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|_| RssError::Internal("password hashing failed".into()))
}

/// Verify a password against a stored Argon2id hash.
pub fn verify_password(hash: &str, password: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// Extract a named cookie value from the `Cookie` header(s).
pub fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    for value in headers.get_all(axum::http::header::COOKIE) {
        let Ok(text) = value.to_str() else {
            continue;
        };
        for part in text.split(';') {
            let Some((key, val)) = part.trim().split_once('=') else {
                continue;
            };
            if key.trim() == name {
                let val = val.trim();
                if validate_token_text(val).is_ok() {
                    return Some(val.to_string());
                }
                return None;
            }
        }
    }
    None
}

/// Constant-time byte comparison for fixed-length secrets.
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Validate token text shape without hashing it.
pub fn validate_token_text(token: &str) -> Result<(), RssError> {
    if token.is_empty() || token.len() > 512 {
        return Err(RssError::Unauthorized("invalid bearer token".into()));
    }
    if token
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || !c.is_ascii_graphic())
    {
        return Err(RssError::Unauthorized("invalid bearer token".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn extracts_bearer_token_case_insensitively() {
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_static("bearer abc123"),
        );
        assert_eq!(bearer_token(&headers).unwrap(), "abc123");
    }

    #[test]
    fn rejects_missing_or_malformed_headers() {
        let headers = HeaderMap::new();
        assert!(bearer_token(&headers).is_err());
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_static("Basic abc"),
        );
        assert!(bearer_token(&headers).is_err());
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer bad token"),
        );
        assert!(bearer_token(&headers).is_err());
    }
}
