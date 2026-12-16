use std::{env, fs};
use std::io::Write;
use std::path::Path;
use serde::Serializer;
use crate::auth::password_auth::Password;

/// Serializes a Password to a boolean
pub fn serialize_password_hash<S>(password_hash: &Option<Password>, s: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    s.serialize_bool(password_hash.is_some())
}

/// Get secret
pub fn get_secret(name: &str) -> Option<String> {
    let mut path = "/run/secrets/".to_string() + name;
    if let Ok(env_var) = env::var(name) {
        if !Path::new(&env_var).exists() {
            return Some(env_var)
        }
        path = env_var;
    }

    fs::read_to_string(path)
        .map(|secret| secret.trim().to_string())
        .ok()
}

#[inline(always)]
pub fn env_var_vec(env_name: &str) -> Vec<String> {
    env::var(env_name).map(|env| env.split(',').map(str::to_owned).collect()).unwrap_or_default()
}

/// The CRL and KRL directories are served while they are rewritten, so a reader must never see a partial file.
pub(crate) fn write_atomically(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let mut tmp_name = path.file_name().ok_or_else(|| anyhow::anyhow!("{} has no file name", path.display()))?.to_owned();
    tmp_name.push(".tmp");
    let tmp_path = path.with_file_name(tmp_name);
    let mut file = fs::File::create(&tmp_path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(&tmp_path, path)?;
    Ok(())
}
