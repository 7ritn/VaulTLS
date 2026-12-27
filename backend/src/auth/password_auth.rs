use crate::constants::ARGON2;
use crate::ApiError;
use argon2::password_hash::phc::PasswordHash;
use argon2::{PasswordHasher, PasswordVerifier};
use std::fmt::Display;
use rusqlite::types::{FromSql, FromSqlResult, ValueRef};

const V2_PREFIX: &str = "v2";

/// Holds the stored value as is. V1 hashes (v1 or no prefix) never verify, but have to be loaded so
/// that the account still counts as having a password.
#[derive(Clone, Debug)]
pub struct Password(String);

impl Display for Password {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromSql for Password {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        String::column_result(value).map(Password)
    }
}

impl Password {
    pub(crate) fn is_outdated(&self) -> bool {
        !self.0.starts_with(V2_PREFIX)
    }

    /// Verify password hash with corresponding password
    pub(crate) fn verify(&self, other: &str) -> bool {
        let Some(hash) = self.0.strip_prefix(V2_PREFIX) else { return false };
        let Ok(password_hash) = PasswordHash::new(hash) else { return false };
        let Ok(client_hash) = Self::to_client_hash(other) else { return false };
        ARGON2.verify_password(client_hash.as_bytes(), &password_hash).is_ok()
    }

    /// Hashes a password using Argon2 client-side
    fn client_hash(password: &str) -> Result<String, ApiError> {
        let salt_str = "VaulTLSVaulTLSVaulTLSVaulTLS";

        let password_hash_string = ARGON2.hash_password_with_salt(password.as_bytes(), salt_str.as_bytes())
            .map_err(|_| ApiError::Other("Failed to hash password".to_string()))?
            .to_string();
        Ok(password_hash_string.to_string())
    }
    
    /// Accepts both the plaintext and the hash sent by the web UI
    fn to_client_hash(password: &str) -> Result<String, ApiError> {
        if password.starts_with("$argon2id") {
            Ok(password.to_string())
        } else {
            Self::client_hash(password)
        }
    }

    pub(crate) fn new(password: &str) -> Result<Password, ApiError> {
        let client_hash = Self::to_client_hash(password)?;
        let hash = ARGON2.hash_password(client_hash.as_bytes())
            .map_err(|_| ApiError::Other("Failed to hash password".to_string()))?;
        Ok(Password(format!("{V2_PREFIX}{hash}")))
    }
}
