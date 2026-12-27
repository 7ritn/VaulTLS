use std::collections::HashMap;
use std::sync::Arc;
use crate::ApiError;
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use rocket::http::Status;
use rocket::request::{FromRequest, Outcome, Request};
use serde::{Deserialize, Serialize};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use const_format::concatcp;
use rocket_okapi::r#gen::OpenApiGenerator;
use rocket_okapi::okapi::openapi3::{Object, SecurityRequirement, SecurityScheme, SecuritySchemeData};
use rocket_okapi::request::{OpenApiFromRequest, RequestHeaderInput};
use uuid::Uuid;
use parking_lot::RwLock;
use tracing::error;
use crate::auth::api_token::{hash_api_token, API_TOKEN_PREFIX};
use crate::data::enums::UserRole;
use crate::data::objects::AppState;

macro_rules! impl_openapi_auth {
    ($guard:ty, $scheme:literal, $usage:literal, $role:literal) => {
        /// Generate OpenAPI documentation fora authentication guard
        impl<'r> OpenApiFromRequest<'r> for $guard {
            fn from_request_input(
                _gen: &mut OpenApiGenerator,
                _name: String,
                _required: bool,
            ) -> rocket_okapi::Result<RequestHeaderInput> {
                let security_scheme = SecurityScheme {
                    description: Some(
                        concatcp!($usage, " Requires user role ", $role).to_owned(),
                    ),
                    data: SecuritySchemeData::ApiKey {
                        name: "auth_token".to_string(),
                        location: "cookie".to_string(),
                    },
                    extensions: Object::default(),
                };
                let mut security_req = SecurityRequirement::new();
                security_req.insert($scheme.to_owned(), Vec::new());
                Ok(RequestHeaderInput::Security(
                    $scheme.to_owned(),
                    security_scheme,
                    security_req,
                ))
            }
        }
    };
}

/// Maps each valid jti to its user id
#[derive(Clone, Debug, Default)]
pub(crate) struct SessionStore(Arc<RwLock<HashMap<String, i64>>>);

impl SessionStore {
    fn insert(&self, jti: String, user_id: i64) {
        self.0.write().insert(jti, user_id);
    }

    fn contains(&self, jti: &str) -> bool {
        self.0.read().contains_key(jti)
    }

    pub(crate) fn invalidate_token(&self, jti: &str) {
        self.0.write().remove(jti);
    }

    pub(crate) fn invalidate_user_tokens(&self, user_id: i64) {
        self.0.write().retain(|_, id| *id != user_id);
    }
}

/// Struct for Rocket guard, accepts a login session or an API token
pub struct Authenticated {
    pub claims: Identity,
}

/// Like [`Authenticated`], requiring UserRole::Admin
pub struct AuthenticatedPrivileged {
    pub _claims: Identity,
}

/// Struct for Rocket guard, accepts only a login session.
/// For everything that could turn a leaked API token into lasting access.
pub struct SessionAuthenticated {
    pub claims: Claims,
}

/// Like [`SessionAuthenticated`], requiring UserRole::Admin
pub struct SessionPrivileged {
    pub claims: Claims,
}

/// The user a request acts as
#[derive(Clone, Debug)]
pub(crate) struct Identity {
    pub(crate) id: i64,
    pub(crate) role: UserRole,
}

enum Credential {
    Session(Claims),
    ApiToken(Identity),
}

impl From<Credential> for Identity {
    fn from(credential: Credential) -> Self {
        match credential {
            Credential::Session(claims) => Identity { id: claims.id, role: claims.role },
            Credential::ApiToken(identity) => identity,
        }
    }
}

/// JWT claims
#[derive(Clone, Serialize, Deserialize, Debug)]
pub(crate) struct Claims {
    pub(crate) jti: String,
    pub(crate) id: i64,
    pub(crate) role: UserRole,
    pub(crate) exp: usize
}

/// Rocket guard implementation
/// Authenticate user through auth_token cookie or API token
#[rocket::async_trait]
impl<'r> FromRequest<'r> for Authenticated {
    type Error = ();

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        match authenticate(request).await {
            Ok(credential) => Outcome::Success(Authenticated { claims: credential.into() }),
            Err(status) => Outcome::Error((status, ()))
        }
    }
}

impl_openapi_auth!(
    Authenticated,
    "JWT Token or API token",
    "Use secure auth_token set by server or an API token (`Authorization: Bearer <token>`) to authenticate.",
    "UserRole::User"
);

/// Rocket guard implementation
/// Authenticate user through auth_token cookie or API token, requiring UserRole::Admin
#[rocket::async_trait]
impl<'r> FromRequest<'r> for AuthenticatedPrivileged {
    type Error = ();

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let claims: Identity = match authenticate(request).await {
            Ok(credential) => credential.into(),
            Err(status) => return Outcome::Error((status, ()))
        };
        if claims.role == UserRole::Admin {
            Outcome::Success(AuthenticatedPrivileged { _claims: claims })
        } else {
            Outcome::Error((Status::Forbidden, ()))
        }
    }
}

impl_openapi_auth!(
    AuthenticatedPrivileged,
    "JWT Token or API token",
    "Use secure auth_token set by server or an API token (`Authorization: Bearer <token>`) to authenticate.",
    "UserRole::Admin"
);

/// Rocket guard implementation
/// Authenticate user through auth_token cookie, API tokens are forbidden
#[rocket::async_trait]
impl<'r> FromRequest<'r> for SessionAuthenticated {
    type Error = ();

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        match authenticate(request).await {
            Ok(Credential::Session(claims)) => Outcome::Success(SessionAuthenticated { claims }),
            Ok(Credential::ApiToken(_)) => Outcome::Error((Status::Forbidden, ())),
            Err(status) => Outcome::Error((status, ()))
        }
    }
}

impl_openapi_auth!(
    SessionAuthenticated,
    "JWT Token",
    "Use secure auth_token set by server to authenticate. API tokens are not accepted.",
    "UserRole::User"
);

/// Rocket guard implementation
/// Authenticate user through auth_token cookie, requiring UserRole::Admin, API tokens are forbidden
#[rocket::async_trait]
impl<'r> FromRequest<'r> for SessionPrivileged {
    type Error = ();

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        match authenticate(request).await {
            Ok(Credential::Session(claims)) if claims.role == UserRole::Admin => {
                Outcome::Success(SessionPrivileged { claims })
            }
            Ok(_) => Outcome::Error((Status::Forbidden, ())),
            Err(status) => Outcome::Error((status, ()))
        }
    }
}

impl_openapi_auth!(
    SessionPrivileged,
    "JWT Token",
    "Use secure auth_token set by server to authenticate. API tokens are not accepted.",
    "UserRole::Admin"
);

/// If the request has an API token, only the token counts and the cookie is ignored.
/// Any other Authorization header is not meant for VaulTLS, e.g. the basic auth of a reverse proxy.
async fn authenticate(request: &Request<'_>) -> Result<Credential, Status> {
    let tokens: Vec<&str> = request.headers().get("Authorization").filter_map(api_token).collect();
    match tokens[..] {
        [] => authenticate_auth_token(request).map(Credential::Session).ok_or(Status::Unauthorized),
        [token] => authenticate_api_token(request, token).await.map(Credential::ApiToken),
        _ => Err(Status::Unauthorized),
    }
}

fn api_token(header: &str) -> Option<&str> {
    let (scheme, token) = header.split_once(' ')?;
    let token = token.trim();
    (scheme.eq_ignore_ascii_case("Bearer") && token.starts_with(API_TOKEN_PREFIX)).then_some(token)
}

async fn authenticate_api_token(request: &Request<'_>, token: &str) -> Result<Identity, Status> {
    let state = request.rocket().state::<AppState>().ok_or(Status::InternalServerError)?;
    let now = chrono::Utc::now().timestamp_millis();

    match state.db.authenticate_api_token(hash_api_token(token), now).await {
        Ok(Some((id, role))) => Ok(Identity { id, role }),
        Ok(None) => Err(Status::Unauthorized),
        Err(e) => {
            error!("Could not check an API token: {e}");
            Err(Status::InternalServerError)
        }
    }
}

fn authenticate_auth_token(request: &Request<'_>) -> Option<Claims> {
    let token = request.cookies().get_private("auth_token")?.value().to_string();
    let config = request.rocket().state::<AppState>()?;

    let jwt_key = config.settings.get_jwt_key().ok()?;
    let decoding_key = DecodingKey::from_secret(&jwt_key).ok()?;
    let validation = Validation::default();

    let claims = decode::<Claims>(&token, &decoding_key, &validation).ok()?.claims;

    match config.sessions.contains(&claims.jti) {
        true => Some(claims),
        false => None
    }
}

/// Generate JWT Token for authentication
pub(crate) fn generate_token(sessions: &SessionStore, jwt_key: &[u8], user_id: i64, user_role: UserRole) -> Result<String, ApiError> {
    let encoding_key = EncodingKey::from_secret(jwt_key)
        .map_err(|_| ApiError::Other("Failed to generate JWT".to_string()))?;
    let expires = SystemTime::now() + Duration::from_secs(60 * 60 /* 1 hour */);
    let expires_unix = expires.duration_since(UNIX_EPOCH).unwrap().as_secs() as usize;
    let jti = Uuid::new_v4().to_string();

    let claims = Claims {
        jti: jti.clone(),
        exp: expires_unix,
        id: user_id,
        role: user_role
    };

    sessions.insert(jti, user_id);

    encode(
        &Header::default(),
        &claims,
        &encoding_key,
    ).map_err(|_| ApiError::Other("Failed to generate JWT".to_string()))
}