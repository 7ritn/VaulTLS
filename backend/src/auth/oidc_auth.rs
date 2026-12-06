use anyhow::anyhow;
use crate::settings::OIDC;
use openidconnect::core::{CoreAuthenticationFlow, CoreClient, CoreProviderMetadata, CoreUserInfoClaims};
use openidconnect::reqwest::{ClientBuilder, Url};
use openidconnect::{reqwest, AccessTokenHash, AuthorizationCode, ClientId, ClientSecret, CsrfToken, IssuerUrl, Nonce, OAuth2TokenResponse, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, Scope, TokenResponse};
use crate::data::enums::UserRole;
use crate::data::objects::User;
use tracing::{warn};

/// OIDC authentication
#[derive(Debug)]
pub(crate) struct OidcAuth {
    client_id: ClientId,
    client_secret: Option<ClientSecret>,
    callback_url: RedirectUrl,
    additional_audiences: Vec<String>,
    provider: CoreProviderMetadata,
    http_client: reqwest::Client,
}

impl OidcAuth {
    /// Populate struct from settings
    pub(crate) async fn new(oidc_config: &OIDC) -> Result<Self, anyhow::Error> {
        let client_id = ClientId::new(oidc_config.id.clone());
        let client_secret = Some(ClientSecret::new(oidc_config.secret.clone()));
        let issuer_url = IssuerUrl::new(oidc_config.auth_url.clone())?;
        let callback_url = RedirectUrl::new(oidc_config.callback_url.clone())?;
        let additional_audiences = oidc_config.additional_audiences.clone();

        let mut builder = ClientBuilder::new()
            .redirect(reqwest::redirect::Policy::none());

        if let Ok(ca_path) = std::env::var("SSL_CERT_FILE") {
            let cert_pem = std::fs::read(&ca_path)
                .map_err(|e| anyhow::anyhow!("Failed to read OIDC CA certificate from {}: {}", ca_path, e))?;
            let ca_cert = reqwest::Certificate::from_pem(&cert_pem)
                .map_err(|e| anyhow::anyhow!("Failed to parse OIDC CA certificate from {}: {}", ca_path, e))?;
            builder = builder.add_root_certificate(ca_cert);

            warn!("Loaded custom CA certificate from {}", ca_path);
        };

        let http_client = builder.build()?;

        let provider = CoreProviderMetadata::discover_async(issuer_url, &http_client).await?;

        Ok(OidcAuth{ client_id, client_secret, callback_url, provider, http_client, additional_audiences})
    }

    /// Generate OIDC authentication URL
    pub(crate) fn generate_oidc_url(&mut self) -> Result<(Url, PkceCodeVerifier, Nonce), anyhow::Error> {
        let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();

        let client = CoreClient::from_provider_metadata(
            self.provider.clone(),
            self.client_id.clone(),
            self.client_secret.clone())
            .set_redirect_uri(self.callback_url.clone());

        let (auth_url, _csrf_token, nonce) = client
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                CsrfToken::new_random,
                Nonce::new_random,
            )
            .add_scope(Scope::new("openid".to_string()))
            .add_scope(Scope::new("profile".to_string()))
            .add_scope(Scope::new("email".to_string()))
            .set_pkce_challenge(pkce_challenge)
            .url();

        Ok((auth_url, pkce_verifier, nonce))
    }

    /// Verify the callback code, which the client received from OIDC provider.
    /// Also returns whether the provider asserted that the email address is verified.
    pub(crate) async fn verify_auth_code(&mut self, code: String, pkce: PkceCodeVerifier, nonce: Nonce) -> anyhow::Result<(User, bool)> {
        let auth_code = AuthorizationCode::new(code.clone());

        let client = CoreClient::from_provider_metadata(
            self.provider.clone(),
            self.client_id.clone(),
            self.client_secret.clone())
            .set_redirect_uri(self.callback_url.clone());

        // Exchange the code for tokens
        let token_response = client
            .exchange_code(auth_code)?
            .set_pkce_verifier(pkce)
            .request_async(&self.http_client)
            .await?;
        
        let Some(id_token) = token_response.id_token() else { return Err(anyhow!("No id token")) };

        let id_token_verifier = client
            .id_token_verifier()
            .set_other_audience_verifier_fn(|aud| self.additional_audiences.contains(aud));

        let claims = id_token.claims(&id_token_verifier, &nonce)?;
        if let Some(expected_access_token_hash) = claims.access_token_hash() {
            let actual_access_token_hash = AccessTokenHash::from_token(
                token_response.access_token(),
                id_token.signing_alg()?,
                id_token.signing_key(&id_token_verifier)?,
            )?;
            if actual_access_token_hash != *expected_access_token_hash {
                return Err(anyhow!("Invalid access token"));
            }
        }

        if let Some(azp) = claims.authorized_party() && &self.client_id != azp {
            return Err(anyhow!("OIDC: azp claim does not match client_id"))
        }

        let userinfo: CoreUserInfoClaims = client
            .user_info(token_response.access_token().clone(), None)?
            .request_async(&self.http_client)
            .await?;

        // Use claims from userinfo instead
        let oidc_id = userinfo.subject();
        let Some(user_email) = userinfo.email().map(|email| email.to_string()) else { return Err(anyhow!("No user email")) };
        let email_verified = userinfo.email_verified().unwrap_or(false);

        let user_name = if let Some(name) = userinfo.preferred_username() {
            name.to_string()
        } else {
            let given_family = if let (Some(given), Some(family)) = (userinfo.given_name(), userinfo.family_name()) {
                match (given.get(None), family.get(None)) {
                    (Some(g), Some(f)) => Some(format!(
                        "{} {}",
                        g.as_str(),
                        f.as_str()
                    )),
                    _ => None,
                }
            } else { None };

            let name = if let Some(name) = userinfo.name() {
                name.get(None).map(|s| s.to_string())
            } else { None };

            if let Some(given_family) = given_family {
                given_family
            } else if let Some(name) = name {
                name
            } else {
                user_email.clone()
            }
        };

        let user = User{
            id: -1,
            name: user_name,
            email: user_email,
            password_hash: None,
            oidc_id: Some(oidc_id.to_string()),
            role: UserRole::User
        };
        Ok((user, email_verified))
    }
}
