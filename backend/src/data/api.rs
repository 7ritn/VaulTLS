use std::io::Cursor;
use rocket::{FromForm, Request, Response};
use rocket::http::{ContentType, Header, Status};
use rocket::response::Responder;
use rocket::serde::json::Json;
use rocket::serde::{Deserialize, Serialize};
use rocket_okapi::r#gen::OpenApiGenerator;
use rocket_okapi::okapi::schemars;
use rocket_okapi::{okapi, JsonSchema, OpenApiError};
use rocket_okapi::okapi::openapi3::{Responses, Response as OAResponse, MediaType, RefOr};
use rocket_okapi::response::OpenApiResponderInner;
use crate::data::enums::{CAType, CertificateRenewMethod, CertificateType, DataFormat, KeyAlgorithm, TimespanUnit, UserRole};
use crate::data::objects::Name;

#[derive(Serialize, Deserialize, JsonSchema)]
pub struct IsSetupResponse {
    pub setup: bool,
    pub password: bool,
    pub oidc: String,
    pub default_language: String,
}

#[derive(Serialize, Deserialize, JsonSchema)]
pub struct SetupRequest {
    pub name: String,
    pub email: String,
    pub ca_name: String,
    pub validity_duration: Option<u64>,
    pub validity_unit: Option<TimespanUnit>,
    pub password: Option<String>,
    pub default_language: Option<String>,
    pub key_algorithm: Option<KeyAlgorithm>,
}

#[derive(Serialize, Deserialize, JsonSchema)]
pub struct LoginRequest {
    pub email: String,
    pub password: String
}

#[derive(Serialize, Deserialize, JsonSchema)]
pub struct ChangePasswordRequest {
    pub old_password: Option<String>,
    pub new_password: String,
}

#[derive(FromForm, JsonSchema)]
pub struct CallbackQuery {
    pub code: String,
    pub state: String
}

#[derive(Serialize, Deserialize, JsonSchema)]
pub struct SetCAPredecessorRequest {
    pub predecessor_id: i64,
}

#[derive(Serialize, Deserialize, JsonSchema)]
pub struct CreateCARequest {
    pub ca_name: Name,
    pub ca_type: CAType,
    pub validity_duration: Option<u64>,
    pub validity_unit: Option<TimespanUnit>,
    pub parent_id: Option<i64>,
    pub predecessor_id: Option<i64>,
    pub key_algorithm: Option<KeyAlgorithm>,
}

#[derive(Serialize, Deserialize, JsonSchema, Debug)]
pub struct CreateUserCertificateRequest {
    pub cert_name: Name,
    pub validity_duration: Option<u64>,
    pub validity_unit: Option<TimespanUnit>,
    pub user_id: i64,
    pub notify_user: Option<bool>,
    pub system_generated_password: bool,
    pub cert_password: Option<String>,
    pub cert_type: Option<CertificateType>,
    pub usage_limit: Option<Vec<String>>,
    pub renew_method: Option<CertificateRenewMethod>,
    pub ca_id: Option<i64>,
    pub key_algorithm: Option<KeyAlgorithm>,
}

pub(crate) struct CertificatePassword(pub(crate) String);

impl<'r> Responder<'r, 'static> for CertificatePassword {
    fn respond_to(self, req: &'r Request<'_>) -> rocket::response::Result<'static> {
        let mut response = Json(self.0).respond_to(req)?;
        response.set_raw_header("Cache-Control", "no-store");
        Ok(response)
    }
}

impl OpenApiResponderInner for CertificatePassword {
    fn responses(generator: &mut OpenApiGenerator) -> Result<Responses, OpenApiError> {
        Json::<String>::responses(generator)
    }
}

/// Listed API token. Deliberately has no field for the token or its hash.
#[derive(Serialize, Deserialize, JsonSchema)]
pub struct ApiToken {
    pub id: i64,
    pub name: String,
    pub user_id: i64,
    pub created_on: i64,
    pub expires_on: i64,
    pub last_used_on: Option<i64>,
}

#[derive(Serialize, Deserialize, JsonSchema)]
pub struct CreateApiTokenRequest {
    pub name: String,
    pub user_id: i64,
    pub expires_on: i64,
}

/// Does not implement Debug, so the token cannot end up in a log
#[derive(Serialize, Deserialize, JsonSchema)]
pub struct CreateApiTokenResponse {
    pub id: i64,
    pub token: String,
}

pub(crate) struct CreatedApiToken(pub(crate) CreateApiTokenResponse);

impl<'r> Responder<'r, 'static> for CreatedApiToken {
    fn respond_to(self, req: &'r Request<'_>) -> rocket::response::Result<'static> {
        let mut response = Json(self.0).respond_to(req)?;
        response.set_raw_header("Cache-Control", "no-store");
        Ok(response)
    }
}

impl OpenApiResponderInner for CreatedApiToken {
    fn responses(generator: &mut OpenApiGenerator) -> Result<Responses, OpenApiError> {
        Json::<CreateApiTokenResponse>::responses(generator)
    }
}

#[derive(Deserialize, Serialize, Debug)]
pub struct DownloadResponse {
    pub content: Vec<u8>,
    pub filename: String,
}

impl DownloadResponse {
    pub fn new(content: Vec<u8>, filename: &str) -> Self {
        Self {
            content,
            filename: filename.to_string(),
        }
    }
}

impl<'r> Responder<'r, 'static> for DownloadResponse {
    fn respond_to(self, _req: &'r Request<'_>) -> rocket::response::Result<'static> {
        Response::build()
            .status(Status::Ok)
            .header(ContentType::Text)
            .header(Header::new(
                "Content-Disposition",
                format!("attachment; filename=\"{}\"", self.filename),
            ))
            .sized_body(self.content.len(), Cursor::new(self.content))
            .ok()
    }
}

impl OpenApiResponderInner for DownloadResponse {
    fn responses(_gen: &mut OpenApiGenerator) -> Result<Responses, OpenApiError> {
        let mut responses = Responses::default();

        responses.responses.insert(
            "200".to_string(),
            RefOr::Object(OAResponse {
                description: "Downloadable binary file".to_string(),
                content: {
                    let mut content = okapi::Map::new();
                    content.insert(
                        "application/octet-stream".to_string(),
                        MediaType {
                            schema: None, // No schema needed for binary
                            ..Default::default()
                        },
                    );
                    content
                },
                ..Default::default()
            }),
        );

        Ok(responses)
    }
}

#[derive(Serialize, Deserialize, JsonSchema)]
pub struct CreateUserRequest {
    pub user_name: String,
    pub user_email: String,
    pub password: Option<String>,
    pub role: UserRole
}

#[derive(Serialize, Deserialize, JsonSchema)]
pub struct ImportCARequest {
    pub cert: String, // PEM or base64 DER
    pub key: String,  // PEM or base64 DER
    pub crl: Option<String>, // PEM or base64 DER
    pub format: DataFormat,
    pub parent_id: Option<i64>,
    pub predecessor_id: Option<i64>,
}

#[derive(Serialize, Deserialize, JsonSchema)]
pub struct ImportUserCertificateRequest {
    pub p12: String, // base64 DER
    pub password: String,
    pub user_id: i64,
    pub ca_id: i64,
    pub renew_method: CertificateRenewMethod,
    pub cert_type: CertificateType,
    pub format: DataFormat,
}
