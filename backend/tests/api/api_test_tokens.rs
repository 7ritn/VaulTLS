use crate::common::constants::{TEST_PASSWORD, TEST_SECOND_USER_EMAIL, TEST_USER_EMAIL};
use crate::common::test_client::VaulTLSClient;
use anyhow::Result;
use rocket::http::{ContentType, Header, Method, Status};
use serde_json::{json, Value};
use vaultls::data::api::{ApiToken, CreateApiTokenRequest, CreateApiTokenResponse};

const DAY_MS: i64 = 24 * 60 * 60 * 1000;

fn in_days(days: i64) -> i64 {
    chrono::Utc::now().timestamp_millis() + days * DAY_MS
}

fn bearer(token: &str) -> Header<'static> {
    Header::new("Authorization", format!("Bearer {token}"))
}

async fn post_token(client: &VaulTLSClient, name: &str, user_id: i64, expires_on: i64) -> (Status, String) {
    let request = CreateApiTokenRequest { name: name.to_string(), user_id, expires_on };
    let response = client
        .post("/tokens")
        .header(ContentType::JSON)
        .body(serde_json::to_string(&request).unwrap())
        .dispatch()
        .await;
    if response.status() == Status::Ok {
        assert_eq!(response.headers().get_one("Cache-Control"), Some("no-store"));
    }
    (response.status(), response.into_string().await.unwrap_or_default())
}

async fn create_token(client: &VaulTLSClient, user_id: i64) -> CreateApiTokenResponse {
    let (status, body) = post_token(client, "ci", user_id, in_days(30)).await;
    assert_eq!(status, Status::Ok);
    serde_json::from_str(&body).unwrap()
}

async fn status_with_headers(client: &VaulTLSClient, method: Method, uri: &str, body: Option<&Value>, headers: &[Header<'static>]) -> Status {
    let mut request = client.req(method, uri.to_string());
    for header in headers {
        request.add_header(header.clone());
    }
    if let Some(body) = body {
        request = request.header(ContentType::JSON).body(body.to_string());
    }
    request.dispatch().await.status()
}

async fn get_with_token(client: &VaulTLSClient, uri: &str, token: &str) -> Status {
    status_with_headers(client, Method::Get, uri, None, &[bearer(token)]).await
}

/// A reverse proxy may use the header for itself
#[tokio::test]
async fn test_other_authorization_headers_have_no_effect() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    let created = create_token(&client, 1).await;
    let others = [
        Header::new("Authorization", ""),
        Header::new("Authorization", "Bearer"),
        Header::new("Authorization", "Basic dGVzdDp0ZXN0"),
        Header::new("Authorization", format!("Basic {}", created.token)),
        Header::new("Authorization", created.token.clone()),
        bearer("eyJhbGciOiJub25lIn0.e30."),
    ];
    for (logged_in, expected) in [(true, Status::Ok), (false, Status::Unauthorized)] {
        for header in &others {
            let status = status_with_headers(&client, Method::Get, "/settings", None, std::slice::from_ref(header)).await;
            assert_eq!(status, expected, "{header:?}, logged in: {logged_in}");
        }
        if logged_in {
            client.logout().await?;
        }
    }
    // Next to such a header, the token still works
    let headers = [Header::new("Authorization", "Basic dGVzdDp0ZXN0"), bearer(&created.token)];
    assert_eq!(status_with_headers(&client, Method::Get, "/users", None, &headers).await, Status::Ok);
    Ok(())
}

/// Everything that needs a normal login, with a body that is valid for an admin session
fn session_only_routes(token_id: i64) -> Vec<(Method, String, Option<Value>)> {
    vec![
        (Method::Get, "/tokens".to_string(), None),
        (Method::Post, "/tokens".to_string(), Some(json!({"name": "new", "user_id": 1, "expires_on": in_days(1)}))),
        (Method::Delete, format!("/tokens/{token_id}"), None),
        (Method::Post, "/users".to_string(), Some(json!({"user_name": "a", "user_email": "a@example.com", "password": "p", "role": 1}))),
        (Method::Put, "/users/1".to_string(), Some(json!({"id": 1, "name": "a", "email": "a@example.com", "role": 1}))),
        (Method::Delete, "/users/2".to_string(), None),
        (Method::Get, "/settings".to_string(), None),
        (Method::Put, "/settings".to_string(), Some(json!({}))),
        (Method::Post, "/auth/change_password".to_string(), Some(json!({"old_password": TEST_PASSWORD, "new_password": "new"}))),
        (Method::Post, "/certificates/ca/import".to_string(), Some(json!({"cert": "", "key": "", "format": "pem"}))),
        (Method::Put, "/certificates/ca/1/predecessor".to_string(), Some(json!({"predecessor_id": 1}))),
        (Method::Post, "/acme/accounts".to_string(), Some(json!({"name": "a", "allowed_domains": ["example.com"], "ca_id": 1}))),
        (Method::Put, "/acme/accounts/1".to_string(), Some(json!({"allowed_domains": ["example.com"]}))),
    ]
}

#[tokio::test]
async fn test_token_authenticates_without_session() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    let created = create_token(&client, 1).await;
    assert_eq!(created.token.len(), "vtls_".len() + 43);
    assert!(created.token.starts_with("vtls_"));
    assert_ne!(created.token, create_token(&client, 1).await.token);
    client.logout().await?;

    assert_eq!(client.get("/users").dispatch().await.status(), Status::Unauthorized);
    assert_eq!(get_with_token(&client, "/users", &created.token).await, Status::Ok);
    let lower_case_scheme = Header::new("Authorization", format!("bearer {}", created.token));
    assert_eq!(status_with_headers(&client, Method::Get, "/users", None, &[lower_case_scheme]).await, Status::Ok);
    Ok(())
}

#[tokio::test]
async fn test_token_works_with_password_login_disabled() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    let created = create_token(&client, 1).await;
    let mut settings = client.get_settings().await?;
    settings["common"]["password_enabled"] = Value::Bool(false);
    client.put_settings(settings).await?;
    client.logout().await?;

    assert_eq!(get_with_token(&client, "/users", &created.token).await, Status::Ok);
    Ok(())
}

#[tokio::test]
async fn test_api_token_never_falls_back_to_cookie() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    let created = create_token(&client, 1).await;
    let deleted = create_token(&client, 1).await;
    let response = client.delete(format!("/tokens/{}", deleted.id)).dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    drop(response);

    let invalid = [
        vec![bearer(&deleted.token)],
        vec![bearer("vtls_wrong")],
        vec![bearer(&created.token[..created.token.len() - 1])],
        vec![bearer("vtls_")],
        vec![bearer(&created.token), bearer("vtls_wrong")],
        vec![Header::new("Authorization", "Basic dGVzdDp0ZXN0"), bearer("vtls_wrong")],
    ];

    for logged_in in [true, false] {
        for headers in &invalid {
            for (method, uri) in [(Method::Get, "/certificates"), (Method::Get, "/users"), (Method::Get, "/settings")] {
                let status = status_with_headers(&client, method, uri, None, headers).await;
                assert_eq!(status, Status::Unauthorized, "{uri} with {headers:?}, logged in: {logged_in}");
            }
        }
        if logged_in {
            // The cookie was valid all the time
            assert_eq!(client.get("/settings").dispatch().await.status(), Status::Ok);
            client.logout().await?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn test_expired_token_is_rejected() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    let expires_on = chrono::Utc::now().timestamp_millis() + 3000;
    let (status, body) = post_token(&client, "short", 1, expires_on).await;
    assert_eq!(status, Status::Ok);
    let created: CreateApiTokenResponse = serde_json::from_str(&body)?;
    assert_eq!(get_with_token(&client, "/users", &created.token).await, Status::Ok);

    tokio::time::sleep(std::time::Duration::from_millis(3100)).await;
    assert_eq!(client.get("/users").dispatch().await.status(), Status::Ok);
    assert_eq!(get_with_token(&client, "/users", &created.token).await, Status::Unauthorized);
    Ok(())
}

#[tokio::test]
async fn test_create_token_validation() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    for (name, user_id, expires_on) in [
        ("ci", 1, in_days(-1)),
        ("ci", 1, chrono::Utc::now().timestamp_millis()),
        ("ci", 1, in_days(367)),
        ("ci", 1, i64::MAX),
        ("ci", 1, i64::MIN),
        ("ci", 99, in_days(1)),
        ("  ", 1, in_days(1)),
    ] {
        assert_eq!(post_token(&client, name, user_id, expires_on).await.0, Status::BadRequest, "{name} {user_id} {expires_on}");
    }
    let without_expiry = json!({"name": "ci", "user_id": 1});
    let status = status_with_headers(&client, Method::Post, "/tokens", Some(&without_expiry), &[]).await;
    assert_eq!(status, Status::UnprocessableEntity);
    assert_eq!(post_token(&client, "ci", 1, in_days(364)).await.0, Status::Ok);

    assert_eq!(client.delete("/tokens/99").dispatch().await.status(), Status::NotFound);
    Ok(())
}

#[tokio::test]
async fn test_user_token_is_limited_to_the_user() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    client.create_user().await?;
    client.create_client_cert(Some(1), None, None).await?;
    client.create_client_cert(Some(2), None, None).await?;
    let created = create_token(&client, 2).await;

    // The admin cookie is still present, but must not widen what the token may do
    let response = client.get("/certificates").header(bearer(&created.token)).dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    let certificates: Value = serde_json::from_str(&response.into_string().await.unwrap())?;
    let user_ids: Vec<_> = certificates.as_array().unwrap().iter().map(|cert| cert["user_id"].as_i64()).collect();
    assert_eq!(user_ids, [Some(2)]);

    let response = client.get("/auth/me").header(bearer(&created.token)).dispatch().await;
    let user: Value = serde_json::from_str(&response.into_string().await.unwrap())?;
    assert_eq!(user["email"], TEST_SECOND_USER_EMAIL);

    for (uri, status) in [
        ("/certificates/1/download", Status::Forbidden),
        ("/certificates/1/password", Status::Forbidden),
        ("/certificates/2/download", Status::Ok),
        ("/certificates/2/password", Status::Ok),
        ("/users", Status::Forbidden),
        ("/acme/accounts", Status::Forbidden),
        ("/acme/orders", Status::Forbidden),
    ] {
        assert_eq!(get_with_token(&client, uri, &created.token).await, status, "{uri}");
    }
    let new_ca = json!({"ca_name": {"cn": "CA", "ou": null}, "ca_type": 0});
    for (method, uri, body) in [
        (Method::Post, "/certificates/ca", Some(&new_ca)),
        (Method::Post, "/certificates/2/revoke", None),
        (Method::Delete, "/certificates/2", None),
        (Method::Delete, "/certificates/ca/1", None),
        (Method::Delete, "/acme/accounts/1", None),
    ] {
        let status = status_with_headers(&client, method, uri, body, &[bearer(&created.token)]).await;
        assert_eq!(status, Status::Forbidden, "{method} {uri}");
    }
    for (method, uri, body) in session_only_routes(created.id) {
        let status = status_with_headers(&client, method, &uri, body.as_ref(), &[bearer(&created.token)]).await;
        assert_eq!(status, Status::Forbidden, "{method} {uri}");
    }
    Ok(())
}

#[tokio::test]
async fn test_admin_token_cannot_gain_lasting_access() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    client.create_user().await?;
    let created = create_token(&client, 1).await;
    let mut settings = client.get_settings().await?;
    settings["acme"]["enabled"] = Value::Bool(true);
    client.put_settings(settings).await?;

    for (method, uri, body) in session_only_routes(created.id) {
        // Forbidden also with the cookie of an admin next to the token
        let status = status_with_headers(&client, method, &uri, body.as_ref(), &[bearer(&created.token)]).await;
        assert_eq!(status, Status::Forbidden, "{method} {uri}");
    }
    let response = client.get("/acme/accounts").header(bearer(&created.token)).dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    assert_eq!(response.into_string().await.unwrap(), "[]");

    // Nothing was changed: the token, both users and the password still exist
    let users: Value = serde_json::from_str(&client.get("/users").dispatch().await.into_string().await.unwrap())?;
    assert_eq!(users.as_array().unwrap().len(), 2);
    assert_eq!(users[0]["email"], TEST_USER_EMAIL);
    let tokens: Vec<ApiToken> = serde_json::from_str(&client.get("/tokens").dispatch().await.into_string().await.unwrap())?;
    assert_eq!(tokens.len(), 1);
    client.logout().await?;
    client.login(TEST_USER_EMAIL, TEST_PASSWORD).await?;
    Ok(())
}

#[tokio::test]
async fn test_admin_token_manages_certificates_and_cas() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    let created = create_token(&client, 1).await;
    client.logout().await?;

    let new_ca = json!({"ca_name": {"cn": "Token CA", "ou": null}, "ca_type": 0});
    let new_cert = json!({"cert_name": {"cn": "Token cert", "ou": null}, "user_id": 1, "system_generated_password": false, "cert_type": 0});
    for (method, uri, body) in [
        (Method::Post, "/certificates/ca", Some(&new_ca)),
        (Method::Get, "/certificates/ca", None),
        (Method::Post, "/certificates", Some(&new_cert)),
        (Method::Get, "/certificates/1/download", None),
        (Method::Post, "/certificates/1/revoke", None),
        (Method::Delete, "/certificates/1", None),
        (Method::Delete, "/certificates/ca/2", None),
    ] {
        let status = status_with_headers(&client, method, uri, body, &[bearer(&created.token)]).await;
        assert_eq!(status, Status::Ok, "{method} {uri}");
    }
    Ok(())
}

#[tokio::test]
async fn test_token_management_requires_admin_session() -> Result<()> {
    let client = VaulTLSClient::new_authenticated_unprivileged().await;
    for (method, uri, body) in session_only_routes(1).into_iter().take(3) {
        let status = status_with_headers(&client, method, &uri, body.as_ref(), &[]).await;
        assert_eq!(status, Status::Forbidden, "{method} {uri}");
    }
    client.logout().await?;
    for (method, uri, body) in session_only_routes(1) {
        let status = status_with_headers(&client, method, &uri, body.as_ref(), &[]).await;
        assert_eq!(status, Status::Unauthorized, "{method} {uri}");
    }
    Ok(())
}

#[tokio::test]
async fn test_deleting_user_invalidates_token() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    client.create_user().await?;
    let created = create_token(&client, 2).await;
    assert_eq!(get_with_token(&client, "/certificates", &created.token).await, Status::Ok);

    assert_eq!(client.delete("/users/2").dispatch().await.status(), Status::Ok);
    assert_eq!(get_with_token(&client, "/certificates", &created.token).await, Status::Unauthorized);
    assert_eq!(client.get("/tokens").dispatch().await.into_string().await.unwrap(), "[]");

    // The next user gets the id of the deleted one
    client.create_user().await?;
    assert_eq!(get_with_token(&client, "/certificates", &created.token).await, Status::Unauthorized);
    Ok(())
}

#[tokio::test]
async fn test_token_list_does_not_contain_the_token() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    let created = create_token(&client, 1).await;
    let list = async || client.get("/tokens").dispatch().await.into_string().await.unwrap();

    let body = list().await;
    assert!(!body.contains(&created.token["vtls_".len()..]));
    let tokens: Value = serde_json::from_str(&body)?;
    let mut fields: Vec<_> = tokens[0].as_object().unwrap().keys().cloned().collect();
    fields.sort();
    assert_eq!(fields, ["created_on", "expires_on", "id", "last_used_on", "name", "user_id"]);
    assert_eq!(tokens[0]["last_used_on"], Value::Null);

    assert_eq!(get_with_token(&client, "/users", &created.token).await, Status::Ok);
    let tokens: Vec<ApiToken> = serde_json::from_str(&list().await)?;
    let last_used_on = tokens[0].last_used_on.expect("Last use was not recorded");
    assert!((chrono::Utc::now().timestamp_millis() - last_used_on).abs() < 60_000);
    Ok(())
}

#[tokio::test]
async fn test_logout_with_token_keeps_session_and_token_valid() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    let created = create_token(&client, 1).await;
    let session = client.cookies().get("auth_token").unwrap().clone();

    let status = status_with_headers(&client, Method::Post, "/auth/logout", None, &[bearer(&created.token)]).await;
    assert_eq!(status, Status::Ok);
    assert_eq!(get_with_token(&client, "/users", &created.token).await, Status::Ok);
    // The session in the cookie was not used, so it was not ended either
    assert_eq!(client.get("/users").cookie(session).dispatch().await.status(), Status::Ok);
    Ok(())
}
