use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use std::env;
use std::net::IpAddr;
use openidconnect::{Nonce, PkceCodeVerifier};
use rocket_okapi::openapi;
use rocket::{delete, get, post, put, State};
use rocket::response::Redirect;
use rocket::serde::json::Json;
use rocket::http::{Cookie, CookieJar, SameSite};
use tracing::{debug, error, info, trace, warn};
use crate::acme::domain::is_valid_dns_name;
use crate::auth::api_token::{generate_api_token, hash_api_token};
use crate::auth::oidc_auth::OidcAuth;
use crate::auth::password_auth::Password;
use crate::auth::session_auth::{generate_token, invalidate_token, Authenticated, AuthenticatedPrivileged, SessionAuthenticated, SessionPrivileged};
use crate::certs::common::{get_password, save_ca, Certificate, CA};
use crate::certs::crl::{ca_serial, create_new_crl, create_crl_params, save_crl, create_and_save_crl, retrieve_crl, parse_imported_crl, crl_needs_renewal, renew_crl_if_needed, CRL_PUBLISH_LOCK};
use crate::certs::ssh_cert::{create_and_save_krl, create_krl, get_ssh_pem, retrieve_krl, SSHCertificateBuilder};
use crate::certs::tls_cert::{get_timestamp, get_tls_pem, parse_ca, parse_p12_metadata, TLSCertificateBuilder};
use crate::constants::VAULTLS_VERSION;
use crate::data::api::{ApiToken, CallbackQuery, CertificatePassword, ChangePasswordRequest, CreateApiTokenRequest, CreateApiTokenResponse, CreateCARequest, CreatedApiToken, CreateUserCertificateRequest, CreateUserRequest, DownloadResponse, ImportCARequest, ImportUserCertificateRequest, IsSetupResponse, LoginRequest, SetCAPredecessorRequest, SetupRequest};
use crate::data::enums::{CAType, CertificateType, DataFormat, KeyAlgorithm, PasswordRule, TimespanUnit, UserRole};
use crate::data::error::ApiError;
use crate::data::objects::{AppState, Name, User};
use crate::db::VaulTLSDB;
use crate::notification::mail::{MailMessage, Mailer};
use crate::notification::notifier::notify_issuer_revoked;
use crate::settings::{FrontendSettings, InnerSettings, Settings};

#[openapi(tag = "Setup")]
#[get("/server/version")]
/// Get the current version of the server.
pub(crate) fn version() -> &'static str {
    VAULTLS_VERSION
}

#[openapi(tag = "Setup")]
#[get("/server/setup")]
/// Get server setup parameters.
pub(crate) async fn is_setup(
    state: &State<AppState>
) -> Result<Json<IsSetupResponse>, ApiError> {
    let is_setup = state.db.is_setup().await.is_ok();
    let has_password = state.settings.get_password_enabled();
    let oidc_url = state.settings.get_oidc().auth_url.clone();
    let default_language = state.settings.get_default_language();
    Ok(Json(IsSetupResponse {
        setup: is_setup,
        password: has_password,
        oidc: oidc_url,
        default_language,
    }))
}

#[openapi(tag = "Setup")]
#[post("/server/setup", format = "json", data = "<setup_req>")]
/// Set up the application. Only possible if DB is not setup.
pub(crate) async fn setup(
    state: &State<AppState>,
    setup_req: Json<SetupRequest>
) -> Result<(), ApiError> {
    if state.db.is_setup().await.is_ok() {
        warn!("Server is already setup.");
        return Err(ApiError::Unauthorized(None))
    }

    if setup_req.password.is_none() && state.settings.get_oidc().auth_url.is_empty() {
        return Err(ApiError::Other("Password is required".to_string()))
    }

    let trim_password = setup_req.password.as_deref().unwrap_or("").trim();

    let password = match trim_password {
        "" => None,
        _ => Some(trim_password)
    };

    let mut password_hash = None;
    if let Some(password) = password {
        state.settings.set_password_enabled(true)?;
        password_hash = Some(Password::new_server_hash(password)?);
    }

    let user = User{
        id: -1,
        name: setup_req.name.clone(),
        email: setup_req.email.clone(),
        password_hash,
        oidc_id: None,
        role: UserRole::Admin,
    };

    let cert_validity = setup_req.validity_duration.unwrap_or(5);
    let cert_validity_unit = setup_req.validity_unit.unwrap_or(TimespanUnit::Year);
    let name = Name {
        cn: setup_req.ca_name.clone(),
        ou: None
    };
    let ca = TLSCertificateBuilder::new()?
        .set_key_algorithm(setup_req.key_algorithm.unwrap_or_default())?
        .set_name(name)?
        .set_valid_until(cert_validity, cert_validity_unit)?
        .build_ca()?;

    if let Some(lang) = setup_req.default_language.clone() {
        state.settings.set_default_language(lang)?;
    }

    // The server counts as set up once a user exists, so a failure must remove the user again
    let user = state.db.insert_user(user).await?;
    if let Err(e) = insert_ca_and_publish(&state.db, ca, async |ca| {
        save_ca(ca)?;
        create_new_crl(&state.db, &state.settings, ca).await?;
        Ok(())
    }).await {
        if let Err(delete_error) = state.db.delete_user(user.id).await {
            error!(user_id = user.id, "Could not remove the user of a failed setup: {delete_error}");
        }
        return Err(e);
    }

    info!("VaulTLS was successfully set up.");

    Ok(())
}

#[openapi(tag = "Authentication")]
#[post("/auth/login", format = "json", data = "<login_req_opt>")]
/// Endpoint to login. Required for most endpoints.
pub(crate) async fn login(
    state: &State<AppState>,
    jar: &CookieJar<'_>,
    login_req_opt: Json<LoginRequest>
) -> Result<(), ApiError> {
    if !state.settings.get_password_enabled() {
        warn!("Password login is disabled.");
        return Err(ApiError::Unauthorized(Some("Password login is disabled".to_string())))
    }
    let user: User = state.db.get_user_by_email(login_req_opt.email.clone()).await.map_err(|_| {
        warn!(user=login_req_opt.email, "Invalid email");
        ApiError::Unauthorized(Some("Invalid credentials".to_string()))
    })?;
    if let Some(password_hash) = user.password_hash {
        if password_hash.verify(&login_req_opt.password) {
            let jwt_key = state.settings.get_jwt_key()?;
            let token = generate_token(&jwt_key, user.id, user.role)?;

            let mut cookie = Cookie::build(("auth_token", token))
                .http_only(true)
                .same_site(SameSite::Lax)
                .secure(true);

            if let Ok(insecure) = env::var("VAULTLS_INSECURE") && insecure == "true" {
                cookie = cookie.secure(false);
            }

            jar.add_private(cookie);

            info!(user=user.name, "Successful password-based user login.");

            if let Password::V1(_) = password_hash {
                info!(user=user.name, "Migrating a user' password to V2.");
                let migration_password = Password::new_double_hash(&login_req_opt.password)?;
                state.db.set_user_password(user.id, migration_password).await?;
            }

            return Ok(());
        } else if let Password::V1(hash_string) = password_hash {
            // User tried to supply a hashed password, but has not been migrated yet
            // Require user to supply plaintext password to log in
            return Err(ApiError::Conflict(hash_string.to_string()))
        }
    }
    warn!(user=user.name, "Invalid password");
    Err(ApiError::Unauthorized(Some("Invalid credentials".to_string())))
}

#[openapi(tag = "Authentication")]
#[post("/auth/change_password", data = "<change_pass_req>")]
/// Endpoint to change password. Not available with an API token.
pub(crate) async fn change_password(
    state: &State<AppState>,
    change_pass_req: Json<ChangePasswordRequest>,
    authentication: SessionAuthenticated
) -> Result<(), ApiError> {
    let user_id = authentication.claims.id;
    let user = state.db.get_user(user_id).await?;
    let password_hash = user.password_hash;

    if let Some(password_hash) = password_hash {
        if let Some(ref old_password) = change_pass_req.old_password {
            if !password_hash.verify(old_password) {
                warn!(user=user.name, "Password Change: Old password is incorrect");
                return Err(ApiError::BadRequest("Old password is incorrect".to_string()))
            }
        } else {
            warn!(user=user.name, "Password Change: Old password is required");
            return Err(ApiError::BadRequest("Old password is required".to_string()))
        }
    }

    let password_hash = Password::new_server_hash(&change_pass_req.new_password)?;
    state.db.set_user_password(user_id, password_hash).await?;
    // todo unset

    info!(user=user.name, "Password Change: Success");

    Ok(())
}

#[openapi(tag = "Authentication")]
#[post("/auth/logout")]
/// Endpoint to logout.
pub(crate) async fn logout(
    jar: &CookieJar<'_>,
    authentication: Option<SessionAuthenticated>
) -> Result<(), ApiError> {
    if let Some(authentication) = authentication {
        invalidate_token(&authentication.claims.jti);
    }
    jar.remove_private("auth_token");
    Ok(())
}

#[openapi(tag = "Authentication")]
#[get("/auth/oidc/login")]
/// Endpoint to initiate OIDC login.
pub(crate) async fn oidc_login(
    state: &State<AppState>,
    jar: &CookieJar<'_>
) -> Result<Redirect, ApiError> {
    let mut oidc_option = state.oidc.lock().await;
    if oidc_option.is_none() {
        // OIDC is not active? Maybe it has since become available
        // Retry setting up OIDC
        let oidc_settings = state.settings.get_oidc();
        let new_oidc = if !oidc_settings.auth_url.is_empty() {
            debug!("OIDC enabled. Trying to connect to {}.", oidc_settings.auth_url);
            OidcAuth::new(&oidc_settings).await.ok()
        } else {
            None
        };

        match new_oidc {
            Some(val) => {
                info!("OIDC is active.");
                *oidc_option = Some(val);
            }
            None => {
                warn!("A user tried to login with OIDC, but OIDC is not configured.");
                return Err(ApiError::BadRequest("OIDC not configured".to_string()));
            }
        }
    }

    let oidc = oidc_option.as_mut().unwrap();
    let (url, pkce_verifier, nonce) = oidc.generate_oidc_url()?;

    let state_data = serde_json::json!({
                "verifier": pkce_verifier.secret(),
                "nonce": nonce.secret(),
            }).to_string();

    let mut cookie = Cookie::build(("oidc_state", state_data))
        .http_only(true)
        .same_site(SameSite::Lax)
        .max_age(time::Duration::minutes(5))
        .secure(true);

    if let Ok(insecure) = env::var("VAULTLS_INSECURE") && insecure == "true" {
        cookie = cookie.secure(false);
    }

    jar.add_private(cookie);

    debug!(url=?url, "Redirecting to OIDC login URL");
    Ok(Redirect::to(url.to_string()))
}

#[openapi(tag = "Authentication")]
#[get("/auth/oidc/callback?<response..>")]
/// Endpoint to handle OIDC callback.
pub(crate) async fn oidc_callback(
    state: &State<AppState>,
    jar: &CookieJar<'_>,
    response: CallbackQuery
) -> Result<Redirect, ApiError> {
    let mut oidc_option = state.oidc.lock().await;

    match &mut *oidc_option {
        Some(oidc) => {
            trace!("Verifying OIDC authentication code.");

            let cookie = jar.get_private("oidc_state")
                .ok_or_else(|| ApiError::BadRequest("OIDC state cookie missing".into()))?;

            let state_json: serde_json::Value = serde_json::from_str(cookie.value())
                .map_err(|_| ApiError::BadRequest("Invalid state format".into()))?;

            let pkce_verifier = PkceCodeVerifier::new(state_json["verifier"].as_str().unwrap().to_string());
            let nonce = Nonce::new(state_json["nonce"].as_str().unwrap().to_string());

            jar.remove_private("oidc_state");

            let (user, email_verified) = oidc.verify_auth_code(response.code.to_string(), pkce_verifier, nonce).await?;

            let link_by_email = email_verified || state.settings.get_oidc().skip_email_verification;
            let user = state.db.register_oidc_user(user, link_by_email).await?;

            let jwt_key = state.settings.get_jwt_key()?;
            let token = generate_token(&jwt_key, user.id, user.role)?;

            let mut cookie = Cookie::build(("auth_token", token))
                .http_only(true)
                .same_site(SameSite::Lax)
                .secure(true);

            if let Ok(insecure) = env::var("VAULTLS_INSECURE") && insecure == "true" {
                cookie = cookie.secure(false);
            }

            jar.add_private(cookie);

            info!(user=user.name, "Successful oidc-based user login");

            Ok(Redirect::to("/overview?oidc=success"))
        }
        None => { Err(ApiError::BadRequest("OIDC not configured".to_string())) },
    }
}

#[openapi(tag = "Authentication")]
#[get("/auth/me")]
/// Endpoint to get the current user. Used to know role of user.
pub(crate) async fn get_current_user(
    state: &State<AppState>,
    authentication: Authenticated
) -> Result<Json<User>, ApiError> {
    let user = state.db.get_user(authentication.claims.id).await?;
    Ok(Json(user))
}

fn ensure_ca_not_revoked(ca: &CA) -> Result<(), ApiError> {
    if ca.revoked_at.is_some() {
        return Err(ApiError::BadRequest(format!("The CA {} has been revoked", ca.id)));
    }
    Ok(())
}

fn validate_parent_ca(ca_valid_until: i64, parent: &CA) -> Result<(), ApiError> {
    if parent.ca_type != CAType::TLS {
        return Err(ApiError::BadRequest(format!("The Parent CA {} is not a TLS CA", parent.id)));
    }
    if parent.parent_id.is_some() {
        return Err(ApiError::BadRequest(format!("The Parent CA {} is not a root CA", parent.id)));
    }
    if ca_valid_until > parent.valid_until {
        return Err(ApiError::BadRequest("The imported CA would expire after its parent CA".to_string()));
    }
    Ok(())
}

/// Requiring the successor to expire later also rules out cycles in the successor chain.
async fn validate_predecessor_ca(db: &VaulTLSDB, predecessor_id: i64, ca: &CA) -> Result<(), ApiError> {
    if ca.ca_type != CAType::TLS {
        return Err(ApiError::BadRequest("Only TLS CAs can have a predecessor, as SSH certificates are not renewed".to_string()));
    }
    let all_cas = db.get_all_ca().await?;
    let predecessor = all_cas.iter()
        .find(|other| other.id == predecessor_id)
        .ok_or_else(|| ApiError::BadRequest(format!("The predecessor CA {} does not exist", predecessor_id)))?;
    if predecessor.ca_type != CAType::TLS {
        return Err(ApiError::BadRequest(format!("The predecessor CA {} is not a TLS CA", predecessor_id)));
    }
    if predecessor.revoked_at.is_some() {
        return Err(ApiError::BadRequest(format!("The predecessor CA {} has been revoked", predecessor_id)));
    }
    if ca.valid_until <= predecessor.valid_until {
        return Err(ApiError::BadRequest("The CA would not expire after its predecessor CA".to_string()));
    }
    if all_cas.iter().any(|other| other.predecessor_id == Some(predecessor_id)) {
        return Err(ApiError::BadRequest(format!("The CA {} already has a successor", predecessor_id)));
    }
    Ok(())
}

fn resolve_key_algorithm(requested: Option<KeyAlgorithm>, issuer: &CA) -> KeyAlgorithm {
    requested
        .or_else(|| KeyAlgorithm::from_cert_der(&issuer.cert).ok())
        .unwrap_or_default()
}

#[openapi(tag = "CA")]
#[post("/certificates/ca/import", format = "json", data = "<payload>")]
/// Import an existing CA. Not available with an API token.
/// `cert` and `key` can be PEM-encoded strings or base64-encoded DER-encoded binary data.
/// `crl` (optional) can also be PEM or base64 DER.
/// The `format` field specifies whether the input is `PEM` or `DER`.
/// If `format` is `DER`, the binary data must be base64-encoded.
/// `parent_id` (optional) identifies the root TLS CA that issued this intermediate CA.
pub(crate) async fn import_ca(
    state: &State<AppState>,
    payload: Json<ImportCARequest>,
    _authentication: SessionPrivileged
) -> Result<Json<i64>, ApiError> {
    let cert_bytes = match payload.format {
        DataFormat::PEM => payload.cert.as_bytes().to_vec(),
        DataFormat::DER => BASE64_STANDARD.decode(&payload.cert).map_err(|e| ApiError::BadRequest(format!("Invalid base64 in cert: {}", e)))?,
    };

    let key_bytes = match payload.format {
        DataFormat::PEM => payload.key.as_bytes().to_vec(),
        DataFormat::DER => BASE64_STANDARD.decode(&payload.key).map_err(|e| ApiError::BadRequest(format!("Invalid base64 in key: {}", e)))?,
    };

    let mut ca = parse_ca(&cert_bytes, &key_bytes, payload.format, 0)?;

    let imported_crl = match &payload.crl {
        Some(crl_str) if !crl_str.is_empty() => {
            let crl_bytes = match payload.format {
                DataFormat::PEM => crl_str.as_bytes().to_vec(),
                DataFormat::DER => BASE64_STANDARD.decode(crl_str).map_err(|e| ApiError::BadRequest(format!("Invalid base64 in CRL: {}", e)))?,
            };
            let imported_crl = parse_imported_crl(&crl_bytes, &ca.cert)
                .map_err(|e| ApiError::BadRequest(format!("Invalid CRL: {e}")))?;
            info!(crl_number = imported_crl.crl_number, revoked = imported_crl.revocations.len(), "Parsed imported CRL");
            ca.crl_number = imported_crl.crl_number;
            Some(imported_crl)
        }
        _ => None,
    };

    if let Some(parent_id) = payload.parent_id {
        let parent = state.db.get_ca_by_id(parent_id).await?;
        validate_parent_ca(ca.valid_until, &parent)?;

        let imported_cert = openssl::x509::X509::from_der(&ca.cert)
            .map_err(|e| ApiError::BadRequest(format!("Invalid imported CA certificate: {}", e)))?;
        let parent_cert = openssl::x509::X509::from_der(&parent.cert)
            .map_err(|e| ApiError::Other(format!("Invalid parent CA certificate: {}", e)))?;
        let parent_public_key = parent_cert.public_key()?;
        if imported_cert.issuer_name().to_der()? != parent_cert.subject_name().to_der()?
            || !imported_cert.verify(&parent_public_key)?
        {
            return Err(ApiError::BadRequest("The imported CA was not issued by the selected parent CA".to_string()));
        }
        ca.parent_id = Some(parent_id);
    }
    if let Some(predecessor_id) = payload.predecessor_id {
        validate_predecessor_ca(&state.db, predecessor_id, &ca).await?;
        ca.predecessor_id = Some(predecessor_id);
    }
    // Keeps a concurrent publish from writing a CRL for the new CA before the imported one is saved
    let _guard = CRL_PUBLISH_LOCK.lock().await;
    let ca = insert_ca_and_publish(&state.db, ca, async |ca| {
        save_ca(ca)?;
        if let Some(imported_crl) = imported_crl {
            state.db.insert_crl_revocations(ca.id, imported_crl.revocations).await?;
            save_crl(imported_crl.der, ca.id)?;
        }
        Ok(())
    }).await?;

    Ok(Json(ca.id))
}

#[openapi(tag = "Certificates")]
#[post("/certificates/import", format = "json", data = "<payload>")]
/// Import an existing user certificate from a PKCS#12 file.
/// `p12` must be a base64-encoded PKCS#12 binary file if `format` is `DER`, or a PEM-encoded PKCS#12 file if `format` is `PEM`.
/// If `format` is `DER`, the binary data must be base64-encoded.
pub(crate) async fn import_user_certificate(
    state: &State<AppState>,
    payload: Json<ImportUserCertificateRequest>,
    _authentication: AuthenticatedPrivileged
) -> Result<Json<Certificate>, ApiError> {
    let p12_bytes = match payload.format {
        DataFormat::PEM => payload.p12.as_bytes().to_vec(),
        DataFormat::DER => BASE64_STANDARD.decode(&payload.p12).map_err(|e| ApiError::BadRequest(format!("Invalid base64 in p12: {}", e)))?,
    };
    let (name, created_on, valid_until) = parse_p12_metadata(&p12_bytes, &payload.password)?;

    let cert = Certificate {
        id: -1,
        name,
        created_on,
        valid_until,
        certificate_type: payload.cert_type,
        user_id: payload.user_id,
        renew_method: payload.renew_method,
        ca_id: payload.ca_id,
        revoked_at: None,
        renewal_error: None,
        data: crate::data::enums::CertData::Pkcs12(p12_bytes),
        password: payload.password.clone(),
    };

    let inserted_cert = state.db.insert_user_cert(cert).await?;
    Ok(Json(inserted_cert))
}

#[openapi(tag = "Certificates")]
#[get("/certificates")]
/// Get all certificates. If admin all certificates are returned, otherwise only certificates owned by the user. Requires authentication.
pub(crate) async fn get_certificates(
    state: &State<AppState>,
    authentication: Authenticated
) -> Result<Json<Vec<Certificate>>, ApiError> {
    let user_id = match authentication.claims.role {
        UserRole::User => Some(authentication.claims.id),
        UserRole::Admin => None
    };
    let certificates = state.db.get_user_certs(user_id, None, None).await?;
    Ok(Json(certificates))
}

#[openapi(tag = "Certificates")]
#[get("/certificates/ca")]
/// Get all CAs.
pub(crate) async fn get_all_ca(
    state: &State<AppState>,
    _authentication: Authenticated
) -> Result<Json<Vec<CA>>, ApiError> {
    let certificates = state.db.get_all_ca().await?;
    Ok(Json(certificates))
}

#[openapi(tag = "Certificates")]
#[post("/certificates/ca", format = "json", data = "<payload>")]
/// Create a new CA. Requires admin role.
pub(crate) async fn create_ca(
    state: &State<AppState>,
    payload: Json<CreateCARequest>,
    _authentication: AuthenticatedPrivileged
) -> Result<Json<i64>, ApiError> {
    let mut ca = match payload.ca_type {
        CAType::TLS => {
            let cert_validity = payload.validity_duration.unwrap_or(5);
            let cert_validity_unit = payload.validity_unit.unwrap_or(TimespanUnit::Year);
            let parent = match payload.parent_id {
                Some(parent_id) => {
                    let ca_valid_until = get_timestamp(cert_validity, cert_validity_unit).unix_timestamp() * 1000;
                    let parent = state.db.get_ca_by_id(parent_id).await?;
                    validate_parent_ca(ca_valid_until, &parent)?;
                    Some(parent)
                }
                None => None,
            };

            let mut builder = TLSCertificateBuilder::new()?
                // Not inherited from the parent, so new CAs under a P-256 chain move to P-384
                .set_key_algorithm(payload.key_algorithm.unwrap_or_default())?
                .set_name(payload.ca_name.clone())?
                .set_valid_until(cert_validity, cert_validity_unit)?;

            if let Some(parent) = parent {
                builder = builder.set_ca(parent)?;
            }

            builder.build_ca()?
        },
        CAType::SSH => {
            SSHCertificateBuilder::new()?
                .set_name(&payload.ca_name.cn)?
                .build_ca()?
        }
    };
    if let Some(predecessor_id) = payload.predecessor_id {
        validate_predecessor_ca(&state.db, predecessor_id, &ca).await?;
        ca.predecessor_id = Some(predecessor_id);
    }

    let ca = insert_ca_and_publish(&state.db, ca, async |ca| {
        save_ca(ca)?;
        if ca.ca_type == CAType::TLS {
            create_new_crl(&state.db, &state.settings, ca).await?;
        }
        Ok(())
    }).await?;
    Ok(Json(ca.id))
}

/// Inserts the CA, then runs `publish`, which saves its files. If that fails, the CA is deleted again, so
/// a retry does not leave a duplicate behind. `publish` should save the CRL last, as it is not removed.
async fn insert_ca_and_publish(
    db: &VaulTLSDB,
    ca: CA,
    publish: impl AsyncFnOnce(&mut CA) -> Result<(), ApiError>,
) -> Result<CA, ApiError> {
    let mut ca = db.insert_ca(ca).await?;
    if let Err(e) = publish(&mut ca).await {
        if let Err(delete_error) = db.delete_ca(ca.id).await {
            error!(ca_id = ca.id, "Could not remove a CA whose creation failed: {delete_error}");
        }
        return Err(e);
    }
    Ok(ca)
}

#[openapi(tag = "Certificates")]
#[post("/certificates", format = "json", data = "<payload>")]
/// Create a new certificate. Requires admin role.
pub(crate) async fn create_user_certificate(
    state: &State<AppState>,
    payload: Json<CreateUserCertificateRequest>,
    _authentication: AuthenticatedPrivileged
) -> Result<Json<Certificate>, ApiError> {
    debug!(cert_name=?payload.cert_name, "Creating certificate");
    trace!("{:?}", payload);

    let use_random_password = should_use_random_password(state, &payload);
    let cert_password = get_password(use_random_password, &payload.cert_password);
    
    let mut ca = get_appropriate_ca(state, &payload).await?;
    ca = ensure_ca_validity(&mut ca, &payload).await?;

    let cert_validity = payload.validity_duration.unwrap_or(1);
    let cert_validity_unit = payload.validity_unit.unwrap_or(TimespanUnit::Year);
    let mut cert = build_certificate(&payload, ca, &cert_password, cert_validity, cert_validity_unit, state).await?;
    
    cert = state.db.insert_user_cert(cert).await?;
    
    info!(cert=cert.name.cn, "New certificate created.");
    trace!("{:?}", cert);
    
    if payload.notify_user == Some(true) {
        send_notification_email(state, payload.user_id, &cert).await;
    }
    
    Ok(Json(cert))
}

fn should_use_random_password(
    state: &State<AppState>,
    payload: &CreateUserCertificateRequest
) -> bool {
    let password_rule = state.settings.get_password_rule();
    let user_password_empty = payload.cert_password.as_deref().unwrap_or("").trim().is_empty();
    
    match password_rule {
        PasswordRule::System => {
            debug!(cert_name=?payload.cert_name, "Using system-supplied password");
            true
        }
        PasswordRule::Required if user_password_empty => {
            debug!(cert_name=?payload.cert_name, "Using system-supplied password");
            true
        }
        _ => {
            debug!(cert_name=?payload.cert_name, "Using user-supplied password");
            payload.system_generated_password
        }
    }
}

async fn get_appropriate_ca(state: &State<AppState>, payload: &CreateUserCertificateRequest) -> Result<CA, ApiError> {
    let ca_result = match payload.ca_id {
        Some(ca_id) => state.db.get_ca_by_id(ca_id).await,
        None => match payload.cert_type {
            Some(CertificateType::SSHClient) | Some(CertificateType::SSHServer) => {
                state.db.get_latest_ssh_ca().await
            }
            _ => state.db.get_latest_tls_ca().await
        }
    };
    
    ca_result.map_err(|_| ApiError::BadRequest(format!("The CA id {:?} does not exist", payload.ca_id)))
}

async fn ensure_ca_validity(ca: &mut CA, payload: &CreateUserCertificateRequest) -> Result<CA, ApiError> {
    ensure_ca_not_revoked(ca)?;

    let cert_validity = payload.validity_duration.unwrap_or(1);
    let cert_validity_unit = payload.validity_unit.unwrap_or(TimespanUnit::Year);
    let cert_validity_time = get_timestamp(cert_validity, cert_validity_unit);

    if ca.valid_until == -1 || (cert_validity_time.unix_timestamp() * 1000) <= ca.valid_until {
        return Ok(ca.clone());
    }

    Err(ApiError::BadRequest("The CA to be used would expire before the certificate".to_string()))
}

async fn build_certificate(
    payload: &CreateUserCertificateRequest,
    ca: CA,
    cert_password: &str,
    validity_duration: u64,
    validity_unit: TimespanUnit,
    state: &State<AppState>
) -> Result<Certificate, ApiError> {
    let cert_type = payload.cert_type.ok_or_else(|| {
        ApiError::BadRequest("Certificate type is required".to_string())
    })?;

    match cert_type {
        CertificateType::SSHClient => build_ssh_cert(payload, ca, cert_password, validity_duration, validity_unit, true),
        CertificateType::SSHServer => build_ssh_cert(payload, ca, cert_password, validity_duration, validity_unit, false),
        CertificateType::TLSClient => build_tls_cert(payload, ca, cert_password, validity_duration, validity_unit, state, true).await,
        CertificateType::TLSServer => build_tls_cert(payload, ca, cert_password, validity_duration, validity_unit, state, false).await,
    }
}

fn build_ssh_cert(
    payload: &CreateUserCertificateRequest,
    ca: CA,
    cert_password: &str,
    validity_duration: u64,
    validity_unit: TimespanUnit,
    is_client: bool,
) -> Result<Certificate, ApiError> {
    let mut cert_builder = SSHCertificateBuilder::new()?
        .set_name(&payload.cert_name.cn)?
        .set_valid_until(validity_duration, validity_unit)?
        .set_renew_method(payload.renew_method.unwrap_or_default())?
        .set_ca(ca)?
        .set_user_id(payload.user_id)?;

    if !cert_password.is_empty() {
        cert_builder = cert_builder.set_password(cert_password)?
    }

    if let Some(ref principals) = payload.usage_limit {
        cert_builder = cert_builder.set_principals(principals)?;
    }

    if is_client {
        cert_builder.build_user().map_err(ApiError::from)
    } else {
        cert_builder.build_host().map_err(ApiError::from)
    }
}

/// Trims the entries and drops empty ones. Rejecting anything that is neither an IP address nor a
/// valid DNS name keeps typos like `[::1]` or `192.168.001.001` from silently becoming DNS SANs.
fn validate_san_names(names: &[String]) -> Result<Vec<String>, ApiError> {
    names.iter()
        .map(|name| name.trim())
        .filter(|name| !name.is_empty())
        .map(|name| {
            if name.parse::<IpAddr>().is_ok() || is_valid_dns_name(name) {
                Ok(name.to_string())
            } else {
                Err(ApiError::BadRequest(format!("Invalid DNS name or IP address: {name}")))
            }
        })
        .collect()
}

async fn build_tls_cert(
    payload: &CreateUserCertificateRequest,
    ca: CA,
    pkcs12_password: &str,
    validity_duration: u64,
    validity_unit: TimespanUnit,
    state: &State<AppState>,
    is_client: bool,
) -> Result<Certificate, ApiError> {
    let mut cert_builder = TLSCertificateBuilder::new()?
        .set_key_algorithm(resolve_key_algorithm(payload.key_algorithm, &ca))?
        .set_name(payload.cert_name.clone())?
        .set_valid_until(validity_duration, validity_unit)?
        .set_renew_method(payload.renew_method.unwrap_or_default())?
        .set_password(pkcs12_password)?
        .set_ca(ca)?
        .set_user_id(payload.user_id)?;

    if is_client {
        if state.settings.get_client_email_san() {
            let user = state.db.get_user(payload.user_id).await?;
            cert_builder = cert_builder.set_email_san(&user.email)?;
        }
        cert_builder.build_client().map_err(ApiError::from)
    } else {
        let san_names = validate_san_names(payload.usage_limit.as_deref().unwrap_or_default())?;
        cert_builder = cert_builder.set_san_names(&san_names)?;
        cert_builder.build_server().map_err(ApiError::from)
    }
}

async fn send_notification_email(state: &State<AppState>, user_id: i64, cert: &Certificate) {
    let user_result = state.db.get_user(user_id).await;
    let Ok(user) = user_result else {
        warn!("Failed to get user for notification email");
        return;
    };
    
    let mail = MailMessage {
        to: format!("{} <{}>", user.name, user.email),
        username: user.name,
        certificate: cert.clone(),
    };
    
    debug!(mail=?mail, "Sending mail notification");
    
    let mailer = state.mailer.clone();
    tokio::spawn(async move {
        if let Some(mailer) = &mut *mailer.lock().await {
            let _ = mailer.notify_new_certificate(mail).await;
        }
    });
}

#[openapi(tag = "Certificates")]
#[get("/certificates/ca/download")]
/// Download the current CA certificate.
pub(crate) async fn download_current_tls_ca(
    state: &State<AppState>
) -> Result<DownloadResponse, ApiError> {
    let ca = state.db.get_latest_tls_ca().await?;
    let pem = get_tls_pem(&ca)?;
    Ok(DownloadResponse::new(pem, "ca_certificate.pem"))
}

#[openapi(tag = "Certificates")]
#[get("/certificates/ca/ssh/download")]
/// Download the current CA certificate.
pub(crate) async fn download_current_ssh_ca(
    state: &State<AppState>
) -> Result<DownloadResponse, ApiError> {
    let ca = state.db.get_latest_ssh_ca().await?;
    let pem = get_ssh_pem(&ca)?;
    Ok(DownloadResponse::new(pem, "ca.pub"))
}

#[openapi(tag = "Certificates")]
#[get("/certificates/ca/all/download")]
/// Download all TLS CA certificates concatenated into a single PEM file.
pub(crate) async fn download_all_tls_ca(
    state: &State<AppState>
) -> Result<DownloadResponse, ApiError> {
    let all_cas = state.db.get_all_ca().await?;
    let mut concatenated_pem = Vec::new();

    for ca in all_cas.iter().filter(|ca| ca.ca_type == CAType::TLS) {
        let pem = get_tls_pem(ca)?;
        concatenated_pem.extend_from_slice(&pem);
    }

    Ok(DownloadResponse::new(concatenated_pem, "all_ca_certificates.pem"))
}

#[openapi(tag = "Certificates")]
#[get("/certificates/ca/<id>/download")]
/// Download a CA certificate identified by id.
pub(crate) async fn download_ca(
    state: &State<AppState>,
    id: i64
) -> Result<DownloadResponse, ApiError> {
    let ca = state.db.get_ca_by_id(id).await?;

    let pem = match ca.ca_type {
        CAType::TLS => get_tls_pem(&ca)?,
        CAType::SSH => get_ssh_pem(&ca)?
    };

    let file_name = match ca.ca_type {
        CAType::TLS => format!("ca_{}.pem", ca.name),
        CAType::SSH => format!("ca_{}.pub", ca.name)
    };

    Ok(DownloadResponse::new(pem, &file_name))
}

#[openapi(tag = "Certificates")]
#[get("/certificates/<id>/download")]
/// Download a user-owned certificate. Requires authentication.
pub(crate) async fn download_certificate(
    state: &State<AppState>,
    id: i64,
    authentication: Authenticated
) -> Result<DownloadResponse, ApiError> {
    let certificate = state.db.get_user_cert_by_id(id).await?;
    if certificate.user_id != authentication.claims.id && authentication.claims.role != UserRole::Admin { return Err(ApiError::Forbidden(None)) }

    let file_name = match certificate.certificate_type {
        CertificateType::TLSClient | CertificateType::TLSServer => format!("{}.p12", certificate.name),
        CertificateType::SSHClient | CertificateType::SSHServer => format!("{}.zip", certificate.name),
    };

    Ok(DownloadResponse::new(certificate.data.into_bytes(), &file_name))
}

#[openapi(tag = "Certificates")]
#[get("/certificates/<id>/password")]
/// Fetch the password for a user-owned certificate. Requires authentication.
pub(crate) async fn fetch_certificate_password(
    state: &State<AppState>,
    id: i64,
    authentication: Authenticated
) -> Result<CertificatePassword, ApiError> {
    let (user_id, password) = state.db.get_user_cert_password(id).await?;
    if user_id != authentication.claims.id && authentication.claims.role != UserRole::Admin { return Err(ApiError::Forbidden(None)) }
    Ok(CertificatePassword(password))
}

#[openapi(tag = "Certificates")]
#[put("/certificates/ca/<id>/predecessor", format = "json", data = "<payload>")]
/// Set the predecessor of a CA that has none yet. Requires admin role. Not available with an API token.
pub(crate) async fn set_ca_predecessor(
    state: &State<AppState>,
    id: i64,
    payload: Json<SetCAPredecessorRequest>,
    _authentication: SessionPrivileged
) -> Result<(), ApiError> {
    let ca = state.db.get_ca_by_id(id).await.map_err(|_| ApiError::NotFound(None))?;
    ensure_ca_not_revoked(&ca)?;
    if ca.predecessor_id.is_some() {
        return Err(ApiError::BadRequest(format!("The CA {} already has a predecessor", id)));
    }
    validate_predecessor_ca(&state.db, payload.predecessor_id, &ca).await?;
    state.db.set_ca_predecessor(id, payload.predecessor_id).await?;
    Ok(())
}

#[openapi(tag = "Certificates")]
#[delete("/certificates/ca/<id>")]
/// Delete a CA. Requires admin role.
pub(crate) async fn delete_ca(
    state: &State<AppState>,
    id: i64,
    _authentication: AuthenticatedPrivileged
) -> Result<(), ApiError> {
    let related_cert_count = state.db.count_user_certs_by_ca_id(id).await?;
    if related_cert_count > 0 {
        return Err(ApiError::BadRequest("The CA still has user certificates attached to it.".to_string()));
    }
    state.db.delete_ca(id).await?;
    Ok(())
}

#[openapi(tag = "Certificates")]
#[post("/certificates/ca/<id>/revoke")]
/// Revoke an intermediate TLS CA. Requires admin role.
pub(crate) async fn revoke_ca(
    state: &State<AppState>,
    id: i64,
    _authentication: AuthenticatedPrivileged
) -> Result<(), ApiError> {
    let _guard = CRL_PUBLISH_LOCK.lock().await;
    let ca = state.db.get_ca_by_id(id).await.map_err(|_| ApiError::NotFound(None))?;
    let (CAType::TLS, Some(parent_id)) = (ca.ca_type, ca.parent_id) else {
        return Err(ApiError::BadRequest("Only intermediate TLS CAs can be revoked".to_string()));
    };
    ensure_ca_not_revoked(&ca)?;

    let mut parent = state.db.get_ca_by_id(parent_id).await.map_err(|_| ApiError::NotFound(None))?;

    // Publish the parent CRL first, so a failure leaves the CA unrevoked and the request can be retried
    let revoked_at = chrono::Utc::now().timestamp();
    let serial = ca_serial(&ca)?;
    let (mut revoked_params, crl_next_update_hours) = create_crl_params(&state.db, &state.settings, &parent).await?;
    // A retry after the parent CRL was saved but the CA was not recorded as revoked
    if !revoked_params.iter().any(|(revoked_serial, _)| *revoked_serial == serial) {
        revoked_params.push((serial.clone(), revoked_at));
    }
    create_and_save_crl(&mut parent, revoked_params, crl_next_update_hours)?;
    state.db.revoke_ca(id, parent_id, serial, revoked_at).await?;
    state.db.increase_ca_crl_number(parent.id, parent.crl_number).await?;

    info!(ca_id = id, parent_ca_id = parent_id, "Intermediate CA revoked");

    let db = state.db.clone();
    let mailer = state.mailer.clone();
    tokio::spawn(async move {
        notify_issuer_revoked(&db, mailer, id).await;
    });
    Ok(())
}

#[openapi(tag = "Certificates")]
#[delete("/certificates/<id>")]
/// Delete a user-owned certificate. Requires admin role.
pub(crate) async fn delete_user_cert(
    state: &State<AppState>,
    id: i64,
    _authentication: AuthenticatedPrivileged
) -> Result<(), ApiError> {
    state.db.delete_user_cert(id).await?;
    Ok(())
}

async fn create_krl_params(db: &VaulTLSDB, ca: &CA) -> Result<Vec<Vec<u8>>, ApiError> {
    assert_eq!(ca.ca_type, CAType::SSH);

    let revocations = db.get_revocations(ca.id).await?;
    Ok(revocations.into_iter().map(|(serial, _)| serial).collect())
}

/// Revoking an already revoked certificate keeps its revocation time and publishes the list again,
/// so a failed publish can be retried. Returns false in that case.
pub(crate) async fn revoke_and_publish(db: &VaulTLSDB, settings: &Settings, cert: &Certificate) -> Result<bool, ApiError> {
    let _guard = CRL_PUBLISH_LOCK.lock().await;
    let mut ca = db.get_ca_by_id(cert.ca_id).await.map_err(|_| ApiError::NotFound(None))?;
    ensure_ca_not_revoked(&ca)?;
    let newly_revoked = db.revoke_user_cert(cert.id, ca.id, cert.get_serial()?).await?;

    match ca.ca_type {
        CAType::TLS => {
            let (revoked_params, crl_next_update_hours) = create_crl_params(db, settings, &ca).await?;
            create_and_save_crl(&mut ca, revoked_params, crl_next_update_hours)?;
        }
        CAType::SSH => {
            let revoked_serials = create_krl_params(db, &ca).await?;
            create_and_save_krl(&mut ca, &revoked_serials)?;
        }
    }
    db.increase_ca_crl_number(ca.id, ca.crl_number).await?;

    Ok(newly_revoked)
}

#[openapi(tag = "Certificates")]
#[post("/certificates/<id>/revoke")]
/// Revoke a user-owned certificate. Requires admin role.
pub(crate) async fn revoke_certificate(
    state: &State<AppState>,
    id: i64,
    authentication: AuthenticatedPrivileged
) -> Result<(), ApiError> {
    let cert = state.db.get_user_cert_by_id(id).await?;
    if cert.user_id != authentication._claims.id && authentication._claims.role != UserRole::Admin { return Err(ApiError::Forbidden(None)) }
    revoke_and_publish(&state.db, &state.settings, &cert).await?;
    Ok(())
}

#[openapi(tag = "Certificates")]
#[get("/certificates/ca/<id>/crl?<format>")]
/// Get the Certificate Revocation List (CRL) for a TLS CA or Key Revocation List (KRL) for an SSH CA.
pub(crate) async fn download_crl(
    state: &State<AppState>,
    id: i64,
    format: Option<DataFormat>
) -> Result<DownloadResponse, ApiError> {
    let ca = state.db.get_ca_by_id(id).await.map_err(|_| ApiError::NotFound(None))?;
    match ca.ca_type {
        CAType::TLS => {
            let crl_der = match retrieve_crl(id) {
                Ok(crl_der) if ca.revoked_at.is_some() || !crl_needs_renewal(&crl_der, state.settings.get_crl_next_update_hours()) => crl_der,
                _ => {
                    let _guard = CRL_PUBLISH_LOCK.lock().await;
                    match renew_crl_if_needed(&state.db, &state.settings, id).await {
                        Ok(Some(crl_der)) => crl_der,
                        Ok(None) => retrieve_crl(id).map_err(|_| ApiError::NotFound(None))?,
                        // E.g. an imported CA whose key cannot be used for signing: serve its stored CRL
                        Err(e) => {
                            warn!(ca_id = id, "Could not renew CRL: {e}");
                            retrieve_crl(id).map_err(|_| e)?
                        }
                    }
                }
            };

            let (crl_data, extension) = match format.unwrap_or_default() {
                DataFormat::DER => (crl_der, "crl"),
                DataFormat::PEM => {
                    let pem = openssl::x509::X509Crl::from_der(&crl_der)
                        .map_err(|e| ApiError::Other(e.to_string()))?
                        .to_pem()
                        .map_err(|e| ApiError::Other(e.to_string()))?;
                    (pem, "pem")
                }
            };

            Ok(DownloadResponse::new(crl_data, &format!("crl-{}.{}", id, extension)))
        }
        CAType::SSH => {
            let krl_bytes = match retrieve_krl(id) {
                Ok(krl_bytes) => krl_bytes,
                Err(_) => {
                    // Probably no certs revoked yet, need to create empty KRL
                    let _guard = CRL_PUBLISH_LOCK.lock().await;
                    match retrieve_krl(id) {
                        Ok(krl_bytes) => krl_bytes,
                        Err(_) => {
                            let mut ca = state.db.get_ca_by_id(id).await.map_err(|_| ApiError::NotFound(None))?;
                            let revoked_serials = create_krl_params(&state.db, &ca).await?;
                            let krl_bytes = create_krl(&mut ca, &revoked_serials)?;
                            crate::certs::ssh_cert::save_krl(krl_bytes.clone(), id)?;
                            state.db.increase_ca_crl_number(ca.id, ca.crl_number).await?;
                            krl_bytes
                        }
                    }
                }
            };
            Ok(DownloadResponse::new(krl_bytes, &format!("krl-{}.krl", id)))
        }
    }
}

#[openapi(tag = "Settings")]
#[get("/settings")]
/// Fetch application settings. Requires admin role. Not available with an API token.
pub(crate) async fn fetch_settings(
    state: &State<AppState>,
    _authentication: SessionPrivileged
) -> Result<Json<FrontendSettings>, ApiError> {
    let frontend_settings = FrontendSettings(state.settings.clone());
    Ok(Json(frontend_settings))
}

#[openapi(tag = "Settings")]
#[put("/settings", format = "json", data = "<payload>")]
/// Update application settings. Requires admin role. Not available with an API token.
pub(crate) async fn update_settings(
    state: &State<AppState>,
    payload: Json<InnerSettings>,
    _authentication: SessionPrivileged
) -> Result<(), ApiError> {
    let mut oidc = state.oidc.lock().await;

    state.settings.set_settings(&payload)?;

    let oidc_settings = state.settings.get_oidc();
    if oidc_settings.is_valid() {
        *oidc = OidcAuth::new(&oidc_settings).await.ok()
    } else {
        *oidc = None;
    }

    match oidc.is_some() {
        true => info!("OIDC is active."),
        false => info!("OIDC is inactive.")
    }

    let mut mailer = state.mailer.lock().await;
    let mail_settings = state.settings.get_mail();
    if mail_settings.is_valid() {
        *mailer = Mailer::new(&mail_settings, &state.settings.get_vaultls_url()).await.ok()
    } else {
        *mailer = None;
    }

    match mailer.is_some() {
        true => info!("Mail notifications are active."),
        false => info!("Mail notifications are inactive.")
    }

    let acme_settings = state.settings.get_acme();
    match acme_settings.enabled {
        true => info!("ACME is active."),
        false => info!("ACME is inactive.")
    }

    info!("Settings updated.");

    Ok(())
}

#[openapi(tag = "Users")]
#[get("/users")]
/// Returns a list of all users. Requires admin role.
pub(crate) async fn get_users(
    state: &State<AppState>,
    _authentication: AuthenticatedPrivileged
) -> Result<Json<Vec<User>>, ApiError> {
    let users = state.db.get_all_user().await?;
    Ok(Json(users))
}

#[openapi(tag = "Users")]
#[post("/users", format = "json", data = "<payload>")]
/// Create a new user. Requires admin role. Not available with an API token.
pub(crate) async fn create_user(
    state: &State<AppState>,
    payload: Json<CreateUserRequest>,
    _authentication: SessionPrivileged
) -> Result<Json<i64>, ApiError> {
    let trim_password = payload.password.as_deref().unwrap_or("").trim();

    let password = match trim_password {
        "" => None,
        _ => Some(trim_password)
    };

    let password_hash = match password {
        Some(p) => Some(Password::new_server_hash(p)?),
        None => None,
    };

    let mut user = User{
        id: -1,
        name: payload.user_name.to_string(),
        email: payload.user_email.to_string(),
        password_hash,
        oidc_id: None,
        role: payload.role
    };

    user = state.db.insert_user(user).await?;

    info!(user=?user, "User created.");
    trace!("{:?}", user);

    Ok(Json(user.id))
}

#[openapi(tag = "Users")]
#[put("/users/<id>", format = "json", data = "<payload>")]
/// Update a user. Requires admin role. Not available with an API token.
pub(crate) async fn update_user(
    state: &State<AppState>,
    id: i64,
    payload: Json<User>,
    authentication: SessionAuthenticated
) -> Result<(), ApiError> {
    if authentication.claims.id != id && authentication.claims.role != UserRole::Admin {
        return Err(ApiError::Forbidden(None))
    }
    if authentication.claims.role == UserRole::User
        && payload.role == UserRole::Admin {
        return Err(ApiError::Forbidden(None))
    }

    let user = User {
        id,
        ..payload.into_inner()
    };
    state.db.update_user(user.clone()).await?;

    info!(user=?user, "User updated.");
    trace!("{:?}", user);

    Ok(())
}

#[openapi(tag = "Users")]
#[delete("/users/<id>")]
/// Delete a user. Requires admin role. Not available with an API token.
pub(crate) async fn delete_user(
    state: &State<AppState>,
    id: i64,
    _authentication: SessionPrivileged
) -> Result<(), ApiError> {
    state.db.delete_user(id).await?;

    info!(user=?id, "User deleted.");

    Ok(())
}

#[openapi(tag = "API tokens")]
#[get("/tokens")]
/// Returns a list of all API tokens, without the tokens themselves. Requires admin role. Not available with an API token.
pub(crate) async fn get_api_tokens(
    state: &State<AppState>,
    _authentication: SessionPrivileged
) -> Result<Json<Vec<ApiToken>>, ApiError> {
    let tokens = state.db.get_all_api_tokens().await?;
    Ok(Json(tokens))
}

#[openapi(tag = "API tokens")]
#[post("/tokens", format = "json", data = "<payload>")]
/// Create an API token that acts as the given user. Requires admin role. Not available with an API token.
/// `expires_on` is a Unix timestamp in milliseconds, at most one year ahead.
/// The token is only returned once.
pub(crate) async fn create_api_token(
    state: &State<AppState>,
    payload: Json<CreateApiTokenRequest>,
    authentication: SessionPrivileged
) -> Result<CreatedApiToken, ApiError> {
    let name = payload.name.trim();
    if name.is_empty() {
        return Err(ApiError::BadRequest("A name is required".to_string()));
    }

    let now = chrono::Utc::now();
    let max_expires_on = now + chrono::Months::new(12);
    if payload.expires_on <= now.timestamp_millis() {
        return Err(ApiError::BadRequest("The expiry date must be in the future".to_string()));
    }
    if payload.expires_on > max_expires_on.timestamp_millis() {
        return Err(ApiError::BadRequest("The expiry date must be at most one year ahead".to_string()));
    }

    let user = state.db.get_user(payload.user_id).await
        .map_err(|_| ApiError::BadRequest(format!("The user {} does not exist", payload.user_id)))?;

    let token = generate_api_token();
    let id = state.db.insert_api_token(
        name.to_string(),
        user.id,
        hash_api_token(&token),
        now.timestamp_millis(),
        payload.expires_on
    ).await?;

    info!(token_id = id, user_id = user.id, created_by = authentication.claims.id, "API token created.");

    Ok(CreatedApiToken(CreateApiTokenResponse { id, token }))
}

#[openapi(tag = "API tokens")]
#[delete("/tokens/<id>")]
/// Revoke an API token. Requires admin role. Not available with an API token.
pub(crate) async fn delete_api_token(
    state: &State<AppState>,
    id: i64,
    authentication: SessionPrivileged
) -> Result<(), ApiError> {
    if !state.db.delete_api_token(id).await? {
        return Err(ApiError::NotFound(None));
    }

    info!(token_id = id, deleted_by = authentication.claims.id, "API token deleted.");

    Ok(())
}
