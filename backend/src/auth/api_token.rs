use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use openssl::sha::sha256;
use rand_core::Rng;

/// Makes leaked tokens easy to find, e.g. for secret scanners, and tells them apart from the bearer tokens of a reverse proxy
pub(crate) const API_TOKEN_PREFIX: &str = "vtls_";

/// Generates a new API token from 256 random bits. Only its hash may be stored.
pub(crate) fn generate_api_token() -> String {
    let mut random = [0u8; 32];
    rand::rng().fill_bytes(&mut random);
    format!("{API_TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(random))
}

/// The token is random, so a fast hash is sufficient
pub(crate) fn hash_api_token(token: &str) -> [u8; 32] {
    sha256(token.as_bytes())
}
