use crate::common::acme::{generate_key, self_signed_cert};
use crate::common::constants::{TEST_CA_NAME, TEST_PASSWORD, TEST_SECOND_USER_EMAIL, TEST_SERVER_CERT_NAME, TEST_USER_EMAIL};
use crate::common::helper::client_hash;
use crate::common::test_client::VaulTLSClient;
use anyhow::Result;
use const_format::concatcp;
use rocket::http::{ContentType, Cookie, Status};
use serde_json::Value;
use vaultls::data::api::{CreateCARequest, CreateUserCertificateRequest, CreateUserRequest, LoginRequest};
use vaultls::data::enums::{CAType, CertificateType, TimespanUnit, UserRole};
use x509_parser::asn1_rs::FromDer;
use x509_parser::prelude::X509Certificate;

#[tokio::test]
async fn test_invalid_authentication() -> Result<()> {
    let client = VaulTLSClient::new_setup().await;

    // Test with missing cookie
    let request = client
        .get("/certificates");
    let response = request.dispatch().await;
    assert_eq!(response.status(), Status::Unauthorized);

    // Test with invalid cookie
    let request = client
        .get("/users")
        .cookie(Cookie::new("auth_token", "eyJhbGciOiJIUzI1NiJ9.eyJSb2xlIjoiQWRtaW4iLCJJZCI6IjEiLCJleHAiOjE5MTAyNDkzMjR9.UMq0kSdrh4tpHRKfG3Fpy5YwCvNutdG34cfHAj4Vb40"));
    let response = request.dispatch().await;
    assert_eq!(response.status(), Status::Unauthorized);

    Ok(())
}

#[tokio::test]
async fn test_sql_injection_prevention() -> Result<()> {
    let client = VaulTLSClient::new_setup().await;

    // Test SQL injection in login
    let malicious_login = LoginRequest{
        email: "mal@example.com'; DROP TABLE users; --".to_string(),
        password: "password".to_string(),
    };
    let request = client
        .post("/auth/login")
        .header(ContentType::JSON)
        .body(serde_json::to_string(&malicious_login)?);

    let response = request.dispatch().await;
    assert_eq!(response.status(), Status::Unauthorized);

    client.login(TEST_USER_EMAIL, TEST_PASSWORD).await?;


    Ok(())
}

#[tokio::test]
async fn test_privilege_escalation() -> Result<()> {
    let client = VaulTLSClient::new_authenticated_unprivileged().await;

    let user_req = CreateUserRequest{
        user_name: "test3".to_string(),
        user_email: "test3@example.com".to_string(),
        password: Some("password".to_string()),
        role: UserRole::Admin,
    };

    // Attempt to create admin user
    let request = client
        .post("/users")
        .header(ContentType::JSON)
        .body(serde_json::to_string(&user_req)?);
    let response = request.dispatch().await;
    assert_eq!(response.status(), Status::Forbidden);

    let mut user = client.get_current_user().await?;
    user.role = UserRole::Admin;
    let request = client
        .put(format!("/users/{}", user.id))
        .header(ContentType::JSON)
        .body(serde_json::to_string(&user)?);
    let response = request.dispatch().await;
    assert_eq!(response.status(), Status::Forbidden);

    assert_eq!(client.set_ca_predecessor(1, 1).await, Status::Forbidden);
    Ok(())
}

#[tokio::test]
async fn test_cert_private_key_protection() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    client.create_client_cert(None, None, None).await?;
    client.create_user().await?;
    client.switch_user().await?;
    let request = client
        .get("/certificates/1/download");
    let response = request.dispatch().await;
    assert_eq!(response.status(), Status::Forbidden);

    Ok(())
}

#[tokio::test]
async fn test_protect_server_settings() -> Result<()> {
    let client = VaulTLSClient::new_authenticated_unprivileged().await;
    let request = client
        .get("/settings");
    let response = request.dispatch().await;
    assert_eq!(response.status(), Status::Forbidden);

    let settings = r#"{"common":{"password_rule":0}}"#;
    let request = client
        .put("/settings")
        .header(ContentType::JSON)
        .body(settings);
    let response = request.dispatch().await;
    assert_eq!(response.status(), Status::Forbidden);

    Ok(())
}

#[tokio::test]
async fn test_create_ca_cannot_outlive_parent() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    let request_data = CreateCARequest {
        ca_name: "Long-lived child CA".into(),
        ca_type: CAType::TLS,
        validity_duration: Some(6),
        validity_unit: Some(TimespanUnit::Year),
        parent_id: Some(1),
        predecessor_id: None,
        key_algorithm: None,
    };

    let response = client
        .post("/certificates/ca")
        .header(ContentType::JSON)
        .body(serde_json::to_string(&request_data)?)
        .dispatch()
        .await;

    assert_eq!(response.status(), Status::BadRequest);

    Ok(())
}

#[tokio::test]
async fn test_create_tls_ca_rejects_ssh_parent() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    client.create_ssh_ca().await?;
    let request_data = CreateCARequest {
        ca_name: "TLS child CA".into(),
        ca_type: CAType::TLS,
        validity_duration: Some(1),
        validity_unit: Some(TimespanUnit::Year),
        parent_id: Some(2),
        predecessor_id: None,
        key_algorithm: None,
    };

    let response = client
        .post("/certificates/ca")
        .header(ContentType::JSON)
        .body(serde_json::to_string(&request_data)?)
        .dispatch()
        .await;

    assert_eq!(response.status(), Status::BadRequest);

    Ok(())
}

#[tokio::test]
async fn test_create_ca_predecessor_validation() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    client.create_ssh_ca().await?;
    let ssh_ca_id = client.get_all_ca().await?.iter().find(|ca| ca.ca_type == CAType::SSH).unwrap().id;

    // Wrong type
    let (status, _) = client.create_tls_ca("Wrong type", 5, TimespanUnit::Year, None, Some(ssh_ca_id)).await?;
    assert_eq!(status, Status::BadRequest);
    // SSH CAs cannot have a predecessor
    let ssh_request = CreateCARequest {
        ca_name: "SSH successor".into(),
        ca_type: CAType::SSH,
        validity_duration: None,
        validity_unit: None,
        parent_id: None,
        predecessor_id: Some(ssh_ca_id),
        key_algorithm: None,
    };
    let response = client.post("/certificates/ca").header(ContentType::JSON).body(serde_json::to_string(&ssh_request)?).dispatch().await;
    assert_eq!(response.status(), Status::BadRequest);
    // Unknown predecessor
    let (status, _) = client.create_tls_ca("Unknown", 5, TimespanUnit::Year, None, Some(999)).await?;
    assert_eq!(status, Status::BadRequest);
    // Does not expire after predecessor (setup CA is valid for 2 years)
    let (status, _) = client.create_tls_ca("Too short", 1, TimespanUnit::Year, None, Some(1)).await?;
    assert_eq!(status, Status::BadRequest);
    // Revoked predecessor
    let revoked_id = client.create_intermediate_ca("Revoked").await?;
    let response = client.post(format!("/certificates/ca/{revoked_id}/revoke")).dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    let (status, _) = client.create_tls_ca("Revoked successor", 5, TimespanUnit::Year, None, Some(revoked_id)).await?;
    assert_eq!(status, Status::BadRequest);

    let (status, _) = client.create_tls_ca("Successor", 5, TimespanUnit::Year, None, Some(1)).await?;
    assert_eq!(status, Status::Ok);
    // Predecessor already has a successor
    let (status, _) = client.create_tls_ca("Duplicate", 6, TimespanUnit::Year, None, Some(1)).await?;
    assert_eq!(status, Status::BadRequest);

    Ok(())
}

#[tokio::test]
async fn test_enforce_random_cert_password() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;

    let mut settings = client.get_settings().await?;
    settings["common"]["password_rule"] = Value::Number(2.into());
    client.put_settings(settings).await?;

    client.create_client_cert(None, Some(TEST_PASSWORD.to_string()), None).await?;

    let request = client
        .get("/certificates/1/password");
    let response = request.dispatch().await;
    let password: String = serde_json::from_str(&response.into_string().await.unwrap())?;
    assert_ne!(password, TEST_PASSWORD);
    assert!(!password.is_empty());

    Ok(())
}

#[tokio::test]
async fn test_enforce_cert_password() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;

    let mut settings = client.get_settings().await?;
    settings["common"]["password_rule"] = Value::Number(1.into());
    client.put_settings(settings).await?;

    client.create_client_cert(None, Some("  ".to_string()), None).await?;

    let request = client
        .get("/certificates/1/password");
    let response = request.dispatch().await;
    let password: String = serde_json::from_str(&response.into_string().await.unwrap())?;
    assert_ne!(password, "  ");
    assert!(!password.is_empty());

    Ok(())
}

#[tokio::test]
async fn access_deleted_users_certs() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    client.create_user().await?;
    client.create_client_cert(Some(2), None, None).await?;
    client.delete("/users/2").dispatch().await;

    let request = client
        .get("/certificates/1/download");
    let response = request.dispatch().await;
    assert_eq!(response.status(), Status::InternalServerError);

    client.create_user().await?;
    client.switch_user().await?;

    let request = client
        .get("/certificates");
    let response = request.dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    assert_eq!(response.into_string().await.unwrap(), "[]");

    Ok(())
}

#[tokio::test]
async fn access_deleted_ca() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    client.create_second_ca().await?;
    client.delete("/certificates/ca/2").dispatch().await;

    let ca_list = client.get_all_ca().await?;
    assert_eq!(ca_list.len(), 1);

    let request = client
        .get("/certificates/2/download");
    let response = request.dispatch().await;
    assert_eq!(response.status(), Status::InternalServerError);

    let ca_pem = client.download_current_tls_ca().await?;
    let ca_x509 = ca_pem.parse_x509()?;

    assert_eq!(ca_x509.subject.to_string(), concatcp!("CN=", TEST_CA_NAME).to_string());

    Ok(())
}

#[tokio::test]
async fn password_disabled_login() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;

    let mut settings = client.get_settings().await?;

    settings["common"]["password_enabled"] = Value::Bool(false);

    client.put_settings(settings).await?;

    client.logout().await?;

    let login_data = LoginRequest{
        email: TEST_USER_EMAIL.to_string(),
        password: TEST_PASSWORD.to_string()
    };

    let request = client
        .post("/auth/login")
        .header(ContentType::JSON)
        .body(serde_json::to_string(&login_data)?);
    let response = request.dispatch().await;
    assert_ne!(response.status(), Status::Ok);

    Ok(())
}

#[tokio::test]
async fn test_create_ca_rejects_unknown_key_algorithm() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    let mut request_data = serde_json::to_value(CreateCARequest {
        ca_name: "Unknown key CA".into(),
        ca_type: CAType::TLS,
        validity_duration: None,
        validity_unit: None,
        parent_id: None,
        predecessor_id: None,
        key_algorithm: None,
    })?;
    request_data["key_algorithm"] = 42.into();

    let response = client
        .post("/certificates/ca")
        .header(ContentType::JSON)
        .body(request_data.to_string())
        .dispatch()
        .await;

    assert_eq!(response.status(), Status::UnprocessableEntity);
    assert_eq!(client.get_all_ca().await?.len(), 1);

    Ok(())
}

#[tokio::test]
async fn test_server_cert_san_validation() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    let create = |san_names: &[&str]| {
        let cert_req = CreateUserCertificateRequest {
            cert_name: TEST_SERVER_CERT_NAME.into(),
            validity_duration: Some(1),
            validity_unit: Some(TimespanUnit::Year),
            user_id: 1,
            notify_user: None,
            system_generated_password: false,
            cert_password: Some(TEST_PASSWORD.to_string()),
            cert_type: Some(CertificateType::TLSServer),
            usage_limit: Some(san_names.iter().map(|s| s.to_string()).collect()),
            renew_method: None,
            ca_id: None,
            key_algorithm: None,
        };
        client.post("/certificates")
            .header(ContentType::JSON)
            .body(serde_json::to_string(&cert_req).unwrap())
    };

    for invalid in ["[::1]", "192.168.001.001", "10.0.0.0/24", "*", "a b", "müller.lan"] {
        let response = create(&["valid.home.lan", invalid]).dispatch().await;
        assert_eq!(response.status(), Status::BadRequest, "{invalid} must be rejected");
    }
    assert!(client.get_certificates().await?.is_empty());

    let response = create(&[" 192.168.1.1 ", "", "  ", "*.home.lan", "app_backend"]).dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    let cert_der = client.download_cert_as_p12("1").await?;
    let (_, cert_x509) = X509Certificate::from_der(&cert_der)?;
    let san = cert_x509.subject_alternative_name()?.expect("No SAN extension");
    let names: Vec<String> = san.value.general_names.iter().map(|name| name.to_string()).collect();
    assert_eq!(names, ["IPAddress(c0:a8:01:01)", "DNSName(*.home.lan)", "DNSName(app_backend)"]);

    Ok(())
}

#[tokio::test]
async fn test_failed_login_matches_unknown_user() -> Result<()> {
    let client = VaulTLSClient::new_setup().await;

    let unknown_user = client.try_login("unknown@example.com", "wrong").await?;
    assert_eq!(unknown_user.0, Status::Unauthorized);

    assert_eq!(client.try_login(TEST_USER_EMAIL, "wrong").await?, unknown_user);
    assert_eq!(client.try_login(TEST_USER_EMAIL, &client_hash("wrong")).await?, unknown_user);

    client.store_v1_password(TEST_USER_EMAIL, TEST_PASSWORD).await;
    assert_eq!(client.try_login(TEST_USER_EMAIL, TEST_PASSWORD).await?, unknown_user);
    assert_eq!(client.try_login(TEST_USER_EMAIL, &client_hash(TEST_PASSWORD)).await?, unknown_user);

    Ok(())
}

#[tokio::test]
async fn test_v1_password_change_requires_old_password() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    client.store_v1_password(TEST_USER_EMAIL, TEST_PASSWORD).await;

    let response = client
        .post("/auth/change_password")
        .header(ContentType::JSON)
        .body(serde_json::json!({ "new_password": "new password" }).to_string())
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::BadRequest);

    Ok(())
}

#[tokio::test]
async fn test_acme_revoke_rejects_forged_cert_with_same_serial() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    client.enable_acme().await?;
    let account = client.register_acme_account(1).await?;
    let (cert, _) = client.issue_acme_cert(&account).await?;

    let attacker_key = generate_key()?;
    let forged = self_signed_cert(&cert.serial_number().to_bn()?, &attacker_key)?;

    assert_eq!(client.acme_revoke(&forged, &attacker_key, None).await?, Status::Forbidden);
    assert_eq!(client.acme_revoke(&forged, &account.key, Some(&account.url)).await?, Status::Forbidden);
    assert!(client.get_certificates().await?.iter().all(|c| c.revoked_at.is_none()));
    assert!(client.get_crl_serials(1).await?.is_empty());

    Ok(())
}

#[tokio::test]
async fn test_deleted_user_session_is_invalidated() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    client.create_user().await?;

    client.login(TEST_SECOND_USER_EMAIL, TEST_PASSWORD).await?;
    let deleted_user_cookie = client.cookies().get_private("auth_token").expect("No auth cookie");
    client.login(TEST_USER_EMAIL, TEST_PASSWORD).await?;

    let response = client.delete("/users/2").dispatch().await;
    assert_eq!(response.status(), Status::Ok);

    let response = client.get("/certificates").private_cookie(deleted_user_cookie.clone()).dispatch().await;
    assert_eq!(response.status(), Status::Unauthorized);

    // SQLite hands the freed id to the next user, who must not inherit the old session
    client.create_user().await?;
    let response = client.get("/auth/me").private_cookie(deleted_user_cookie).dispatch().await;
    assert_eq!(response.status(), Status::Unauthorized);

    Ok(())
}

#[tokio::test]
async fn test_acme_revoke_with_cert_key_or_account_key() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    client.enable_acme().await?;
    let account = client.register_acme_account(1).await?;
    let (first, first_key) = client.issue_acme_cert(&account).await?;
    let (second, _) = client.issue_acme_cert(&account).await?;

    assert_eq!(client.acme_revoke(&first, &first_key, None).await?, Status::Ok);
    assert_eq!(client.acme_revoke(&second, &account.key, Some(&account.url)).await?, Status::Ok);
    assert!(client.get_certificates().await?.iter().all(|c| c.revoked_at.is_some()));

    Ok(())
}
