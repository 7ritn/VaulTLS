use crate::constants::ARGON2;
use crate::ApiError;
use argon2::password_hash::phc::PasswordHash;
use argon2::{password_hash, PasswordHasher, PasswordVerifier};
use std::fmt::Display;
use rusqlite::types::{FromSql, FromSqlError, FromSqlResult, ValueRef};

#[derive(Clone, Debug)]
pub struct Password(String);

impl Display for Password {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "v2{}", self.0)
    }
}

impl TryFrom<&str> for Password {
    type Error = password_hash::Error;

    fn try_from(s: &str) -> Result<Self, Self::Error> {
        // Anything else is a V1 hash of the plaintext password (v1 or no prefix), which is not supported anymore
        let hash = s.strip_prefix("v2").ok_or(password_hash::Error::Version)?;
        PasswordHash::new(hash)?;
        Ok(Password(hash.to_string()))
    }
}

impl FromSql for Password {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        match value {
            ValueRef::Text(s) => {
                let s = String::from_utf8_lossy(s).to_string();
                Password::try_from(s.as_str()).map_err(|_| FromSqlError::InvalidType)
            },
            _ => Err(FromSqlError::InvalidType),
        }
    }
}

impl Password {
    /// Verify password hash with corresponding password
    pub(crate) fn verify(&self, other: &str) -> bool {
        let Ok(password_hash) = PasswordHash::new(&self.0) else { return false };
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
        Ok(Password(hash.to_string()))
    }
}
