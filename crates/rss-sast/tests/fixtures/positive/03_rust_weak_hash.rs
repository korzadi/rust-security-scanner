use sha1::Sha1;

pub fn legacy_digest() -> Sha1 {
    Sha1::new()
}
