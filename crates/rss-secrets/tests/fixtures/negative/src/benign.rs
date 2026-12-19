//! Synthetic benign fixture for false-positive evaluation.

pub const DOC_URL: &str = "https://example.com/docs/getting-started?mode=read";
pub const HEX_DIGEST: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
pub const REPEATED: &str = "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB";
pub const LOWERCASE_ID: &str = "550e8400-e29b-41d4-a716-446655440000";
pub const SHORT_BLOB: &str = "Xk9mQ2vR7pL4wT8nB3";
pub const MESSAGE: &str = "this is a human readable sentence with no secrets";

pub fn configure() {
    // Placeholders and environment references must not be reported.
    let password = "changeme";
    let password = "correct horse battery staple";
    let api_key = "${API_KEY}";
    let api_key = "example-api-key-value";
    let api_key = "REPLACE_ME_NOW";
    let token = "short";
    let secret = get();
    let private_key = config.private_key;
    let _ = (password, api_key, token, secret, private_key);
}
