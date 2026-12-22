use std::{env, fs};
use std::fs::OpenOptions;
use std::io::Write;
use std::sync::Arc;
use anyhow::anyhow;
use derive_deref::Deref;
use openssl::base64;
use parking_lot::RwLock;
use rand::fill;
use rocket::serde;
use rocket::serde::json::serde_json;
use rocket::serde::{Deserialize, Serialize};
use rocket::serde::ser::SerializeStruct;
use rocket_okapi::JsonSchema;
use schemars::schema::{ObjectValidation, Schema, SchemaObject, SingleOrVec};
use schemars::SchemaGenerator;
use serde::{Deserializer, Serializer};
use crate::data::enums::{MailEncryption, PasswordRule};
use crate::constants::SETTINGS_FILE_PATH;
use crate::{helper, ApiError};
use crate::helper::get_secret;

/// Settings for the backend.
#[derive(Clone, Default, Debug, Deref)]
pub(crate) struct Settings (Arc<RwLock<InnerSettings>>);

impl Serialize for Settings {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        // Use blocking to get the inner value since serialize isn't async
        let inner = self.0.read();
        inner.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Settings {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let inner = InnerSettings::deserialize(deserializer)?;
        Ok(Settings(Arc::new(RwLock::new(inner))))
    }
}

impl JsonSchema for Settings {
    fn schema_name() -> String {
        "Settings".to_string()
    }

    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        InnerSettings::json_schema(generator)
    }
}


#[derive(Serialize, Deserialize, JsonSchema, Clone, Default, Debug)]
pub(crate) struct InnerSettings {
    #[serde(default)]
    mail: Mail,
    #[serde(default)]
    common: Common,
    #[serde(default)]
    auth: Auth,
    #[serde(default)]
    oidc: OIDC,
    #[serde(default)]
    logic: Logic,
    #[serde(default)]
    acme: Acme,
}

/// Wrapper for the settings to make them serializable for the frontend.
#[derive(Deserialize, Default)]
pub(crate) struct FrontendSettings(pub(crate) Settings);

/// Serialize the settings for the frontend.
impl Serialize for FrontendSettings {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let settings = self.0.read();
        let mut state = serializer.serialize_struct("Settings", 1)?;
        state.serialize_field("common", &settings.common)?;
        state.serialize_field("mail", &settings.mail)?;
        state.serialize_field("oidc", &settings.oidc)?;
        state.serialize_field("acme", &settings.acme)?;
        state.end()
    }
}


/// Schematize the settings for the API
impl JsonSchema for FrontendSettings {
    fn schema_name() -> String {
        "FrontendSettings".to_string()
    }

    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        let mut props = schemars::Map::new();

        props.insert(
            "common".to_string(),
            generator.subschema_for::<Common>(),
        );
        props.insert(
            "mail".to_string(),
            generator.subschema_for::<Mail>(),
        );
        props.insert(
            "oidc".to_string(),
            generator.subschema_for::<OIDC>(),
        );
        props.insert(
            "acme".to_string(),
            generator.subschema_for::<Acme>(),
        );

        Schema::Object(SchemaObject {
            instance_type: Some(SingleOrVec::Single(Box::new(schemars::schema::InstanceType::Object))),
            object: Some(Box::new(ObjectValidation {
                properties: props,
                required: schemars::Set::from_iter(vec![
                    "common".to_string(),
                    "mail".to_string(),
                    "oidc".to_string(),
                    "acme".to_string(),
                ]),
                ..Default::default()
            })),
            ..Default::default()
        })
    }
}

/// Common settings for the backend.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug)]
pub(crate) struct Common {
    password_enabled: bool,
    vaultls_url: String,
    #[serde(default)]
    password_rule: PasswordRule,
    #[serde(default = "default_crl_hours")]
    crl_next_update_hours: i64,
    #[serde(default = "default_language_value")]
    default_language: String,
    #[serde(default = "default_true")]
    client_email_san: bool,
    #[serde(default = "default_true")]
    apple_profile_minimal: bool,
    #[serde(default)]
    apple_profile_complete: bool,
}

fn default_crl_hours() -> i64 { 7 * 24 }

/// CRLs are checked every quarter of their validity, so this keeps that at 30 minutes or more.
pub(crate) const MIN_CRL_NEXT_UPDATE_HOURS: i64 = 2;
/// Keeps nextUpdate well inside the range `time` and X.509 GeneralizedTime can represent.
pub(crate) const MAX_CRL_NEXT_UPDATE_HOURS: i64 = 10 * 365 * 24;
fn default_true() -> bool { true }
fn default_acme_rate_limit() -> u32 { 20 }
fn default_language_value() -> String { "en".to_string() }

impl Common {
    /// Replace common settings with environment variables.
    fn load_from_env(&mut self) {
        if let Ok(password_enabled) = env::var("VAULTLS_PASSWORD_ENABLED") {
            self.password_enabled = password_enabled == "true";
        }
        if let Ok(vaultls_url) = env::var("VAULTLS_URL") {
            self.vaultls_url = vaultls_url;
        }
        if let Ok(client_email_san) = env::var("VAULTLS_CLIENT_EMAIL_SAN") {
            self.client_email_san = client_email_san == "true";
        }
    }
}

impl Default for Common {
    fn default() -> Self {
        Self{
            password_enabled: Default::default(),
            vaultls_url: Default::default(),
            password_rule: Default::default(),
            crl_next_update_hours: 7 * 24,
            default_language: "en".to_string(),
            client_email_san: true,
            apple_profile_minimal: true,
            apple_profile_complete: false,
        }
    }
}

/// ACME settings for the backend.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Default, Debug)]
pub(crate) struct Acme {
    #[serde(default)]
    pub(crate) enabled: bool,
    #[serde(default)]
    pub(crate) notify_issuance: bool,
    #[serde(default)]
    pub(crate) dns_resolver: String,
    #[serde(default = "default_true")]
    pub(crate) rate_limit_enabled: bool,
    #[serde(default = "default_acme_rate_limit")]
    pub(crate) rate_limit: u32,
    #[serde(default)]
    pub(crate) accept_invalid_certs: bool,
}

impl Acme {
    fn load_from_env(&mut self) {
        if let Ok(enabled) = env::var("VAULTLS_ACME_ENABLED") {
            self.enabled = enabled == "true";
        }
        if let Ok(dns_resolver) = env::var("VAULTLS_ACME_DNS_RESOLVER") {
            self.dns_resolver = dns_resolver;
        }
    }
}

/// Mail settings for the backend.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Default, Debug)]
pub(crate) struct Mail {
    pub(crate) smtp_host: String,
    pub(crate) smtp_port: u16,
    pub(crate) encryption: MailEncryption,
    pub(crate) username: Option<String>,
    pub(crate) password: Option<String>,
    pub(crate) from: String
}

impl Mail {
    /// Check if the mail settings are valid.
    pub(crate) fn is_valid(&self) -> bool {
        !self.smtp_host.is_empty() && self.smtp_port > 0 && !self.from.is_empty()
    }

    /// Replace mail settings with environment variables.
    fn load_from_env(&mut self) {
        let get_env = || -> anyhow::Result<Mail> {
            let host = env::var("VAULTLS_MAIL_HOST")?;
            let port = env::var("VAULTLS_MAIL_PORT")?;
            let encryption = env::var("VAULTLS_MAIL_ENCRYPTION").unwrap_or_default().into();
            let username = env::var("VAULTLS_MAIL_USERNAME").ok();
            let password = get_secret("VAULTLS_MAIL_PASSWORD");
            let from = env::var("VAULTLS_MAIL_FROM").unwrap_or_default();

            Ok(Mail{
                smtp_host: host,
                smtp_port: port.parse().expect("Mail port is not a number"),
                encryption,
                username,
                password,
                from,
            })
        };

        if let Ok(oidc_env) = get_env() {
            *self = oidc_env;
        }
    }
}

/// Authentication settings for the backend.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug)]
pub(crate) struct Auth {
    jwt_key: String,
}

impl Default for Auth {
    fn default() -> Self {
        Self{ jwt_key: generate_jwt_key(), }
    }
}

/// OpenID Connect settings for the backend.
#[derive(Serialize, Deserialize, JsonSchema, Clone, Default, Debug)]
#[allow(clippy::upper_case_acronyms)]
pub(crate) struct OIDC {
    pub(crate) id: String,
    pub(crate) secret: String,
    pub(crate) auth_url: String,
    pub(crate) callback_url: String,
    #[serde(skip)]
    pub(crate) additional_audiences: Vec<String>,
    #[serde(default)]
    pub(crate) skip_email_verification: bool,
}

impl OIDC {
    /// Check if the OIDC settings are valid.
    pub(crate) fn is_valid(&self) -> bool {
        !(self.id.is_empty() || self.secret.is_empty() || self.auth_url.is_empty() || self.callback_url.is_empty())
    }
    
    /// Replace OIDC settings with environment variables.
    fn load_from_env(&mut self) {
        let get_env = || -> anyhow::Result<OIDC> {
            let id = env::var("VAULTLS_OIDC_ID")?;
            let secret = get_secret("VAULTLS_OIDC_SECRET").ok_or(anyhow!("No OIDC Secret specified"))?;
            let auth_url = env::var("VAULTLS_OIDC_AUTH_URL")?;
            let callback_url = env::var("VAULTLS_OIDC_CALLBACK_URL")?;
            let additional_audiences = helper::env_var_vec("VAULTLS_OIDC_ADDITIONAL_AUDIENCES");
            Ok(OIDC{ id, secret, auth_url, callback_url, additional_audiences, skip_email_verification: self.skip_email_verification })
        };

        if let Ok(oidc_env) = get_env() {
            *self = oidc_env;
        }
        if let Ok(skip) = env::var("VAULTLS_OIDC_SKIP_EMAIL_VERIFICATION") {
            self.skip_email_verification = skip == "true";
        }
    }
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Default, Debug)]
pub(crate) struct Logic {
    pub(crate) db_encrypted: bool,
}


/// Generates a new JWT key.
fn generate_jwt_key() -> String {
    let mut secret = [0u8; 32];
    fill(&mut secret);
    base64::encode_block(&secret)
}

impl InnerSettings {
    fn save_to_file(&self, file_path: Option<&str>) -> Result<(), ApiError> {
        let path = file_path.unwrap_or(SETTINGS_FILE_PATH);

        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
            .map_err(|e| ApiError::Other(format!("Failed to open settings file: {e}")))?;

        let contents = serde_json::to_string_pretty(self)
            .map_err(|e| ApiError::Other(format!("Failed to serialize settings: {e}")))?;

        file.write_all(contents.as_bytes())
            .map_err(|e| ApiError::Other(format!("Failed to write settings: {e}")))?;

        file.sync_all()
            .map_err(|e| ApiError::Other(format!("Failed to flush settings to disk: {e}")))?;

        Ok(())
    }

    fn set_settings(&mut self, settings: &InnerSettings) -> Result<(), ApiError> {
        if !(MIN_CRL_NEXT_UPDATE_HOURS..=MAX_CRL_NEXT_UPDATE_HOURS).contains(&settings.common.crl_next_update_hours) {
            return Err(ApiError::BadRequest(format!(
                "crl_next_update_hours must be between {MIN_CRL_NEXT_UPDATE_HOURS} and {MAX_CRL_NEXT_UPDATE_HOURS}"
            )));
        }
        self.common = settings.common.clone();
        self.mail = settings.mail.clone();

        let additional_audiences = self.oidc.additional_audiences.clone();
        self.oidc = settings.oidc.clone();
        self.oidc.additional_audiences = additional_audiences;

        self.acme = settings.acme.clone();

        self.save_to_file(None)
    }
    fn get_jwt_key(&self) -> Result<Vec<u8>, ApiError> {
        base64::decode_block(self.auth.jwt_key.as_str())
            .map_err(|_| ApiError::Other("Failed to decode jwt key".to_string()))
    }

    fn get_mail(&self) -> &Mail { &self.mail }
    fn get_oidc(&self) -> &OIDC { &self.oidc }
    fn get_vaultls_url(&self) -> &str { &self.common.vaultls_url }
    // settings.json is not validated on load
    fn get_crl_next_update_hours(&self) -> i64 {
        self.common.crl_next_update_hours.clamp(MIN_CRL_NEXT_UPDATE_HOURS, MAX_CRL_NEXT_UPDATE_HOURS)
    }
    fn get_client_email_san(&self) -> bool { self.common.client_email_san }
    fn get_apple_profile_minimal(&self) -> bool { self.common.apple_profile_minimal }
    fn get_apple_profile_complete(&self) -> bool { self.common.apple_profile_complete }
    fn get_db_encrypted(&self) -> bool { self.logic.db_encrypted }
    fn get_default_language(&self) -> &str { &self.common.default_language }

    fn set_default_language(&mut self, lang: String) -> Result<(), ApiError> {
        if lang.len() != 2 || !lang.chars().all(|c| c.is_ascii_alphabetic()) {
            return Err(ApiError::BadRequest(
                "default_language must be exactly two letters".into(),
            ));
        }
        self.common.default_language = lang;
        self.save_to_file(None)
    }

    fn set_password_enabled(&mut self, password_enabled: bool) -> Result<(), ApiError>{
        self.common.password_enabled = password_enabled;
        self.save_to_file(None)
    }

    fn set_db_encrypted(&mut self) -> Result<(), ApiError>{
        self.logic.db_encrypted = true;
        self.save_to_file(None)
    }

    fn get_password_enabled(&self) -> bool {
        self.common.password_enabled
    }

    fn get_password_rule(&self) -> PasswordRule { self.common.password_rule }

    fn get_acme(&self) -> &Acme { &self.acme }

    fn get_acme_enabled(&self) -> bool { self.acme.enabled }

    fn get_notify_acme_issuance(&self) -> bool { self.acme.notify_issuance }

    fn get_acme_dns_resolver(&self) -> &str { &self.acme.dns_resolver }

    fn get_acme_accept_invalid_certs(&self) -> bool { self.acme.accept_invalid_certs }
}

impl Settings {
    /// Load saved settings from a file
    pub(crate) fn load_from_file(file_path: Option<&str>) -> Result<Self, ApiError> {
        let path = file_path.unwrap_or(SETTINGS_FILE_PATH);

        let mut settings = if std::path::Path::new(path).exists() {
            let settings_string = fs::read_to_string(path)
                .map_err(|e| ApiError::Other(format!("Failed to read settings: {e}")))?;

            serde_json::from_str::<InnerSettings>(&settings_string)
                .map_err(|e| ApiError::Other(format!("Settings file is corrupt! Refusing to overwrite: {e}")))?
        } else {
            InnerSettings::default()
        };

        settings.common.load_from_env();
        settings.mail.load_from_env();
        settings.oidc.load_from_env();
        settings.acme.load_from_env();

        settings.save_to_file(Some(path))?;

        Ok(Settings(Arc::new(RwLock::new(settings))))
    }

    /// Set the settings and save them to the file.
    pub(crate) fn set_settings(&self, new: &InnerSettings) -> Result<(), ApiError> {
        let mut settings = self.0.write();
        settings.set_settings(new)
    }

    /// Get the JWT key from the settings.
    pub(crate) fn get_jwt_key(&self) -> Result<Vec<u8>, ApiError> {
        let settings = self.0.read();
        settings.get_jwt_key()
    }
    
    pub(crate) fn get_mail(&self) -> Mail {
        let settings = self.0.read();
        settings.get_mail().clone()
    }
    pub(crate) fn get_oidc(&self) -> OIDC {
        let settings = self.0.read();
        settings.get_oidc().clone()
    }
    pub(crate) fn get_vaultls_url(&self) -> String {
        let settings = self.0.read();
        settings.get_vaultls_url().trim_end_matches('/').to_string()
    }
    pub(crate) fn get_crl_next_update_hours(&self) -> i64 {
        let settings = self.0.read();
        settings.get_crl_next_update_hours()
    }
    pub(crate) fn get_client_email_san(&self) -> bool {
        let settings = self.0.read();
        settings.get_client_email_san()
    }
    pub(crate) fn get_apple_profile_minimal(&self) -> bool {
        let settings = self.0.read();
        settings.get_apple_profile_minimal()
    }
    pub(crate) fn get_apple_profile_complete(&self) -> bool {
        let settings = self.0.read();
        settings.get_apple_profile_complete()
    }
    pub(crate) fn get_db_encrypted(&self) -> bool {
        let settings = self.0.read();
        settings.get_db_encrypted()
    }
    
    pub(crate) fn set_password_enabled(&self, password_enabled: bool) -> Result<(), ApiError>{
        let mut settings = self.0.write();
        settings.set_password_enabled(password_enabled)
    }

    pub(crate) fn set_db_encrypted(&self) -> Result<(), ApiError>{
        let mut settings = self.0.write();
        settings.set_db_encrypted()
    }

    pub(crate) fn get_password_enabled(&self) -> bool {
        let settings = self.0.read();
        settings.get_password_enabled()
    }

    pub(crate) fn get_password_rule(&self) -> PasswordRule {
        let settings = self.0.read();
        settings.get_password_rule()
    }

    pub(crate) fn get_acme(&self) -> Acme {
        let settings = self.0.read();
        settings.get_acme().clone()
    }

    pub(crate) fn get_acme_enabled(&self) -> bool {
        let settings = self.0.read();
        settings.get_acme_enabled()
    }

    pub(crate) fn get_notify_acme_issuance(&self) -> bool {
        let settings = self.0.read();
        settings.get_notify_acme_issuance()
    }

    pub(crate) fn get_acme_dns_resolver(&self) -> String {
        let settings = self.0.read();
        settings.get_acme_dns_resolver().to_string()
    }

    pub(crate) fn get_acme_accept_invalid_certs(&self) -> bool {
        let settings = self.0.read();
        settings.get_acme_accept_invalid_certs()
    }
    
    pub(crate) fn get_default_language(&self) -> String {
        let settings = self.0.read();
        settings.get_default_language().to_string()
    }

    pub(crate) fn set_default_language(&self, lang: String) -> Result<(), ApiError> {
        let mut settings = self.0.write();
        settings.set_default_language(lang)
    }
}
