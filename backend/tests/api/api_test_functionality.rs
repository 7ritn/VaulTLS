use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use std::env::temp_dir;
use std::fs;
use std::process::Command;
use x509_parser::revocation_list::CertificateRevocationList;
use crate::common::constants::*;
use crate::common::helper::{client_hash, extract_ssh_cert_key_bundle, get_timestamp_ms, get_timestamp_s};
use crate::common::test_client::VaulTLSClient;
use anyhow::{anyhow, Result};
use const_format::{concatcp, formatcp};
use openssl::nid::Nid;
use openssl::pkcs12::Pkcs12;
use openssl::x509::X509;
use rocket::http::{ContentType, Status};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, ServerConfig};
use std::sync::Arc;
use std::time::Duration;
use argon2::PasswordHasher;
use serde_json::Value;
use ssh_key::certificate::CertType;
use time::ext::NumericalDuration;
use time::OffsetDateTime;
use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};
use tokio::time::sleep;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use vaultls::data::enums::{CAType, CertificateRenewMethod, CertificateType, KeyAlgorithm, TimespanUnit, UserRole};
use vaultls::data::objects::User;
use x509_parser::asn1_rs::FromDer;
use x509_parser::extensions::{DistributionPointName, ParsedExtension};
use x509_parser::oid_registry::{OID_PKIX_AUTHORITY_INFO_ACCESS, OID_X509_EXT_CRL_DISTRIBUTION_POINTS};
use x509_parser::prelude::{RevokedCertificate, X509Certificate};
use vaultls::certs::common::{Certificate, CA};
use vaultls::constants::ARGON2;
use vaultls::data::api::{CreateCARequest, CreateUserCertificateRequest, IsSetupResponse, SetupRequest};

#[tokio::test]
async fn test_version() -> Result<()>{

    let client = VaulTLSClient::new().await;

    let request = client
        .get("/server/version");
    let response = request.dispatch().await;

    assert_eq!(response.status(), Status::Ok);
    assert_eq!(response.content_type(), Some(ContentType::Plain));
    assert_eq!(response.into_string().await, Some("v1.5.0".into()));

    Ok(())
}

#[tokio::test]
async fn test_is_setup() -> Result<()> {
    let client = VaulTLSClient::new_setup().await;

    let request = client
        .get("/server/setup");
    let response = request.dispatch().await;

    assert_eq!(response.status(), Status::Ok);
    assert_eq!(response.content_type(), Some(ContentType::JSON));

    let is_setup: IsSetupResponse = serde_json::from_str(&response.into_string().await.unwrap())?;
    assert!(is_setup.setup);
    assert!(is_setup.password);
    assert_eq!(is_setup.oidc, String::new());

    Ok(())
}

#[tokio::test]
async fn test_ca_download() -> Result<()>{
    let client = VaulTLSClient::new_authenticated().await;

    let old_cas: Vec<CA> = client.get_all_ca().await?;
    assert_eq!(old_cas.len(), 1);

    let ca_by_id_pem = client.download_tls_ca_by_id(1).await?;
    let ca_pem = client.download_current_tls_ca().await?;
    assert_eq!(ca_pem, ca_by_id_pem);
    let ca_x509 = ca_pem.parse_x509()?;

    assert_eq!(ca_x509.subject.to_string(), concatcp!("CN=", TEST_CA_NAME).to_string());

    let bc = ca_x509.basic_constraints()?.expect("No basic constraints");
    assert!(bc.value.ca);

    Ok(())
}

#[tokio::test]
async fn test_login() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;

    let user: User = client.get_current_user().await?;
    assert_eq!(user.id, 1);
    assert_eq!(user.name, TEST_USER_NAME);
    assert_eq!(user.email, TEST_USER_EMAIL);
    assert_eq!(user.role, UserRole::Admin);

    Ok(())
}

#[tokio::test]
async fn test_setup_hash() -> Result<()> {
    let client = VaulTLSClient::new().await;

    let salt_str = "VaulTLSVaulTLSVaulTLSVaulTLS".to_owned();
    let password_hash = ARGON2.hash_password_with_salt(TEST_PASSWORD.as_bytes(), salt_str.as_bytes()).expect("hash_password");

    let setup_data = SetupRequest{
        name: TEST_USER_NAME.to_string(),
        email: TEST_USER_EMAIL.to_string(),
        ca_name: TEST_CA_NAME.to_string(),
        validity_duration: Some(1),
        validity_unit: Some(TimespanUnit::Year),
        password: Some(password_hash.to_string()),
        default_language: None,
        key_algorithm: None,
    };

    let request = client
        .post("/server/setup")
        .header(ContentType::JSON)
        .body(serde_json::to_string(&setup_data)?);
    let response = request.dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    drop(response);

    client.login(TEST_USER_EMAIL, &password_hash.to_string()).await?;

    Ok(())

}

#[tokio::test]
async fn test_login_hash() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    client.logout().await?;

    let salt_str = "VaulTLSVaulTLSVaulTLSVaulTLS".to_owned();
    let password_hash = ARGON2.hash_password_with_salt(TEST_PASSWORD.as_bytes(), salt_str.as_bytes()).expect("hash_password");

    client.login(TEST_USER_EMAIL, &password_hash.to_string()).await
}

#[tokio::test]
async fn test_plaintext_password_change_allows_hashed_login() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;

    let response = client
        .post("/auth/change_password")
        .header(ContentType::JSON)
        .body(serde_json::json!({ "old_password": TEST_PASSWORD, "new_password": "new password" }).to_string())
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    drop(response);
    client.logout().await?;

    client.login(TEST_USER_EMAIL, &client_hash("new password")).await
}

#[tokio::test]
async fn test_create_client_certificate() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    let cert = client.create_client_cert(None, None, None).await?;

    let now = get_timestamp_ms(0);
    let valid_until = get_timestamp_ms(1);

    assert_eq!(cert.id, 1);
    assert_eq!(cert.name, TEST_CLIENT_CERT_NAME.into());
    assert!(now > cert.created_on && cert.created_on > now - 10000 /* 10 seconds */);
    assert!(valid_until > cert.valid_until && cert.valid_until > valid_until - 10000 /* 10 seconds */);
    assert_eq!(cert.certificate_type, CertificateType::TLSClient);
    assert_eq!(cert.user_id, 1);
    assert_eq!(cert.renew_method , CertificateRenewMethod::Renew);
    assert_eq!(cert.ca_id, 1);
    Ok(())
}

#[tokio::test]
async fn test_fetch_client_certificates() -> Result<()> {
    let client = VaulTLSClient::new_with_cert().await;

    let request = client
        .get("/certificates");
    let response = request.dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    assert_eq!(response.content_type(), Some(ContentType::JSON));

    let certs: Vec<Certificate> = serde_json::from_str(&response.into_string().await.unwrap())?;
    assert_eq!(certs.len(), 1);

    let cert = &certs[0];
    let now = get_timestamp_ms(0);
    let valid_until = get_timestamp_ms(1);

    assert_eq!(cert.id, 1);
    assert_eq!(cert.name, TEST_CLIENT_CERT_NAME.into());
    assert!(now > cert.created_on && cert.created_on > now - 10000 /* 10 seconds */);
    assert!(valid_until > cert.valid_until && cert.valid_until > valid_until - 10000 /* 10 seconds */);
    assert_eq!(cert.certificate_type, CertificateType::TLSClient);
    assert_eq!(cert.user_id, 1);


    Ok(())
}

#[tokio::test]
async fn test_download_client_certificate() -> Result<()> {
    let client = VaulTLSClient::new_with_cert().await;

    let cert_der = client.download_cert_as_p12("1").await?;
    let (_, cert_x509) = X509Certificate::from_der(&cert_der)?;
    assert_eq!(cert_x509.subject.to_string(), concatcp!("CN=", TEST_CLIENT_CERT_NAME).to_string());

    let xku = cert_x509.extended_key_usage()?.expect("No extended key usage");
    assert!(xku.value.client_auth);

    match cert_x509.get_extension_unique(&OID_X509_EXT_CRL_DISTRIBUTION_POINTS)?.unwrap().parsed_extension() {
        ParsedExtension::CRLDistributionPoints(ext) => {
            let a = ext.points[0].distribution_point.clone().unwrap();
            match a {
                DistributionPointName::FullName(a) => {
                    assert_eq!(a[0].to_string(), "URI(http://dummy-crl/crl/crl-1.crl)")
                }
                DistributionPointName::NameRelativeToCRLIssuer(_) => {}
            }
        },
        _ => return Err(anyhow!("No CRL DP extension"))
    }

    Ok(())
}

/// With `VAULTLS_OCSP_URL` set, OCSP is tested in `tests/ocsp.rs`.
#[tokio::test]
async fn test_ocsp_is_off_by_default() -> Result<()> {
    let client = VaulTLSClient::new_with_cert().await;

    let cert_der = client.download_cert_as_p12("1").await?;
    let (_, cert_x509) = X509Certificate::from_der(&cert_der)?;
    assert!(cert_x509.get_extension_unique(&OID_PKIX_AUTHORITY_INFO_ACCESS)?.is_none());

    // A valid request, so only the missing setting can be the reason
    let cert = X509::from_der(&cert_der)?;
    let issuer = X509::from_der(&client.download_current_tls_ca().await?.contents)?;
    let mut request = openssl::ocsp::OcspRequest::new()?;
    request.add_id(openssl::ocsp::OcspCertId::from_cert(openssl::hash::MessageDigest::sha1(), &cert, &issuer)?)?;
    let request = request.to_der()?;
    let response = client.post("/ocsp/1").body(&request).dispatch().await;
    assert_eq!(response.status(), Status::NotFound);
    let response = client.get(format!("/ocsp/1/{}", BASE64_STANDARD.encode(&request))).dispatch().await;
    assert_eq!(response.status(), Status::NotFound);

    Ok(())
}

#[tokio::test]
async fn test_fetch_password_for_client_certificate() -> Result<()> {
    let client = VaulTLSClient::new_with_cert().await;

    let request = client
        .get("/certificates/1/password");
    let response = request.dispatch().await;

    assert_eq!(response.status(), Status::Ok);
    assert_eq!(response.content_type(), Some(ContentType::JSON));
    assert_eq!(
        response.headers().get_one("Cache-Control"),
        Some("no-store")
    );

    let password: String = serde_json::from_str(&response.into_string().await.unwrap())?;
    assert_eq!(password, TEST_PASSWORD);

    Ok(())
}

#[tokio::test]
async fn test_delete_client_certificate() -> Result<()> {
    let client = VaulTLSClient::new_with_cert().await;

    let request = client
        .delete("/certificates/1");
    let response = request.dispatch().await;

    assert_eq!(response.status(), Status::Ok);

    let request = client
        .get("/certificates/1/download");
    let response = request.dispatch().await;
    assert_eq!(response.status(), Status::InternalServerError);
    Ok(())
}

#[tokio::test]
async fn test_create_server_certificate() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    client.create_server_cert().await?;

    let cert_der = client.download_cert_as_p12("1").await?;
    let (_, cert_x509) = X509Certificate::from_der(&cert_der)?;
    assert_eq!(cert_x509.subject.to_string(), concatcp!("CN=", TEST_SERVER_CERT_NAME).to_string());

    let xku = cert_x509.extended_key_usage()?.expect("No extended key usage");
    assert!(xku.value.server_auth);

    Ok(())
}

#[tokio::test]
async fn test_tls_connection() -> Result<()> {
    let client = VaulTLSClient::new_with_cert().await;
    client.create_server_cert().await?;

    let request = client
        .get("/certificates/ca/download");
    let response = request.dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    let Some(ref ca_cert_pem) = response.into_bytes().await else { return Err(anyhow::anyhow!("No body")) };

    let request = client
        .get("/certificates/1/download");
    let response = request.dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    let Some(ref client_cert_p12) = response.into_bytes().await else { return Err(anyhow::anyhow!("No body")) };

    let request = client
        .get("/certificates/2/download");
    let response = request.dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    let Some(ref server_cert_p12) = response.into_bytes().await else { return Err(anyhow::anyhow!("No body")) };

    establish_tls_connection(ca_cert_pem, client_cert_p12, server_cert_p12, None).await?;

    Ok(())
}

#[tokio::test]
async fn test_create_user() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    client.create_user().await?;

    let request = client
        .get("/users");
    let response = request.dispatch().await;

    assert_eq!(response.status(), Status::Ok);
    assert_eq!(response.content_type(), Some(ContentType::JSON));

    let users: Vec<User> = serde_json::from_str(&response.into_string().await.unwrap())?;
    assert_eq!(users.len(), 2);

    client.switch_user().await?;

    let user: User = client.get_current_user().await?;
    assert_eq!(user.id, 2);
    assert_eq!(user.name, TEST_SECOND_USER_NAME);
    assert_eq!(user.email, TEST_SECOND_USER_EMAIL);
    assert_eq!(user.role, UserRole::User);

    Ok(())
}

#[tokio::test]
async fn test_update_user() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    let mut user = client.get_current_user().await?;

    assert_eq!(user.email, TEST_USER_EMAIL);

    user.email = TEST_SECOND_USER_EMAIL.to_string();

    let request = client
        .put("/users/1")
        .header(ContentType::JSON)
        .body(serde_json::to_string(&user)?);
    let response = request.dispatch().await;
    assert_eq!(response.status(), Status::Ok);

    user = client.get_current_user().await?;
    assert_eq!(user.email, TEST_SECOND_USER_EMAIL);

    Ok(())
}

#[tokio::test]
async fn test_delete_user() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    client.create_user().await?;

    let request = client
        .delete("/users/2");
    let response = request.dispatch().await;
    assert_eq!(response.status(), Status::Ok);

    Ok(())
}

#[tokio::test]
async fn test_create_cert_for_second_user() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    client.create_user().await?;
    client.create_client_cert(Some(2), Some(TEST_PASSWORD.to_string()), None).await?;
    client.switch_user().await?;
    let cert_der = client.download_cert_as_p12("1").await?;
    let (_, cert_x509) = X509Certificate::from_der(&cert_der)?;

    assert_eq!(cert_x509.subject.to_string(), concatcp!("CN=", TEST_CLIENT_CERT_NAME).to_string());

    let xku = cert_x509.subject_alternative_name()?.expect("No subject alternative name");
    assert_eq!(xku.value.general_names[0].to_string(), formatcp!("RFC822Name({})", TEST_SECOND_USER_EMAIL));

    Ok(())
}

#[tokio::test]
async fn test_create_client_cert_without_email_san() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    let mut settings = client.get_settings().await?;
    assert_eq!(settings["common"]["client_email_san"], true);

    settings["common"]["client_email_san"] = Value::Bool(false);
    client.put_settings(settings).await?;

    client.create_client_cert(None, Some(TEST_PASSWORD.to_string()), None).await?;
    let cert_der = client.download_cert_as_p12("1").await?;
    let (_, cert_x509) = X509Certificate::from_der(&cert_der)?;

    assert_eq!(cert_x509.subject.to_string(), concatcp!("CN=", TEST_CLIENT_CERT_NAME).to_string());
    assert!(cert_x509.subject_alternative_name()?.is_none());

    Ok(())
}

#[tokio::test]
async fn test_create_new_ca() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    client.create_second_ca().await?;
    let new_cas: Vec<CA> = client.get_all_ca().await?;

    let now = get_timestamp_ms(0);
    let valid_until = get_timestamp_ms(15);

    assert_eq!(new_cas.len(), 2);
    assert_eq!(new_cas[1].name, TEST_SECOND_CA_NAME.to_string().into());
    assert_eq!(new_cas[1].id, 2);
    assert!(now >= new_cas[1].created_on && new_cas[1].created_on > now - 10000 /* 10 seconds */);
    assert!(valid_until >= new_cas[1].valid_until && new_cas[1].valid_until > valid_until - 10000 /* 10 seconds */);

    let ca_by_id_pem = client.download_tls_ca_by_id(2).await?;
    let ca_pem = client.download_current_tls_ca().await?;
    assert_eq!(ca_pem, ca_by_id_pem);
    let ca_x509 = ca_pem.parse_x509()?;

    assert_eq!(ca_x509.subject.to_string(), concatcp!("CN=", TEST_SECOND_CA_NAME).to_string());

    let bc = ca_x509.basic_constraints()?.expect("No basic constraints");
    assert!(bc.value.ca);

    let old_ca = client.download_tls_ca_by_id(1).await?;
    let old_ca_x509 = old_ca.parse_x509()?;
    assert_eq!(old_ca_x509.subject.to_string(), concatcp!("CN=", TEST_CA_NAME).to_string());

    Ok(())
}

#[tokio::test]
async fn test_intermediate_ca_issues_and_downloads_certificate() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    let ca_request = CreateCARequest {
        ca_name: "Intermediate CA".into(),
        ca_type: CAType::TLS,
        // Longer than the one-year certificates, shorter than the two-year root
        validity_duration: Some(18),
        validity_unit: Some(TimespanUnit::Month),
        parent_id: Some(1),
        predecessor_id: None,
        key_algorithm: None,
    };
    let response = client
        .post("/certificates/ca")
        .header(ContentType::JSON)
        .body(serde_json::to_string(&ca_request)?)
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let intermediate_ca_id: i64 = serde_json::from_str(&response.into_string().await.unwrap())?;

    let cas = client.get_all_ca().await?;
    let intermediate_ca = cas.iter().find(|ca| ca.id == intermediate_ca_id).unwrap();
    assert_eq!(intermediate_ca.parent_id, Some(1));

    let certificate = client.create_client_cert(None, Some(TEST_PASSWORD.to_string()), Some(intermediate_ca_id)).await?;
    assert_eq!(certificate.ca_id, intermediate_ca_id);

    let downloaded_p12 = client.download_cert(&certificate.id.to_string()).await?;
    let parsed_p12 = Pkcs12::from_der(&downloaded_p12)?.parse2(TEST_PASSWORD)?;
    let leaf_certificate = parsed_p12.cert.expect("No user certificate in PKCS#12");
    let chain = parsed_p12.ca.expect("No issuer chain in PKCS#12");
    assert_eq!(chain.len(), 1);
    let intermediate_certificate = chain.get(0).expect("No intermediate CA in PKCS#12");

    let intermediate_pem = client.download_cert(&format!("ca/{intermediate_ca_id}")).await?;
    let downloaded_intermediate = X509::from_pem(&intermediate_pem)?;
    assert_eq!(intermediate_certificate.to_der()?, downloaded_intermediate.to_der()?);
    let root_pem = client.download_cert("ca/1").await?;
    let root_certificate = X509::from_pem(&root_pem)?;

    let current_chain = X509::stack_from_pem(&client.download_cert("ca").await?)?;
    assert_eq!(current_chain.len(), 2);
    assert_eq!(current_chain[0].to_der()?, downloaded_intermediate.to_der()?);
    assert_eq!(current_chain[1].to_der()?, root_certificate.to_der()?);

    let root_public_key = root_certificate.public_key()?;
    let intermediate_public_key = intermediate_certificate.public_key()?;
    assert!(downloaded_intermediate.verify(&root_public_key)?);
    assert!(leaf_certificate.verify(&intermediate_public_key)?);

    let intermediate_der = downloaded_intermediate.to_der()?;
    let (_, intermediate_x509) = X509Certificate::from_der(&intermediate_der)?;
    match intermediate_x509.get_extension_unique(&OID_X509_EXT_CRL_DISTRIBUTION_POINTS)?.unwrap().parsed_extension() {
        ParsedExtension::CRLDistributionPoints(ext) => {
            match ext.points[0].distribution_point.clone().unwrap() {
                DistributionPointName::FullName(a) => {
                    assert_eq!(a[0].to_string(), "URI(http://dummy-crl/crl/crl-1.crl)")
                }
                DistributionPointName::NameRelativeToCRLIssuer(_) => {}
            }
        },
        _ => return Err(anyhow!("No CRL DP extension"))
    }

    Ok(())
}

#[tokio::test]
async fn test_revoke_intermediate_ca_updates_parent_crl() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    let intermediate_ca_id = client.create_intermediate_ca("Intermediate CA to revoke").await?;

    let response = client.post("/certificates/ca/1/revoke").dispatch().await;
    assert_eq!(response.status(), Status::BadRequest);

    let intermediate_pem = client.download_tls_ca_by_id(intermediate_ca_id).await?;
    let (_, intermediate_cert) = X509Certificate::from_der(&intermediate_pem.contents)?;
    let serial = intermediate_cert.tbs_certificate.serial.to_bytes_be();

    let response = client
        .post(format!("/certificates/ca/{intermediate_ca_id}/revoke"))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);

    let cas = client.get_all_ca().await?;
    let revoked_ca = cas.iter().find(|ca| ca.id == intermediate_ca_id).unwrap();
    assert!(revoked_ca.revoked_at.is_some());
    let root_crl_number = cas.iter().find(|ca| ca.id == 1).unwrap().crl_number;

    let response = client.post(format!("/certificates/ca/{intermediate_ca_id}/revoke")).dispatch().await;
    assert_eq!(response.status(), Status::BadRequest);
    let cas = client.get_all_ca().await?;
    assert_eq!(cas.iter().find(|ca| ca.id == 1).unwrap().crl_number, root_crl_number);

    let cert_request = CreateUserCertificateRequest {
        cert_name: TEST_CLIENT_CERT_NAME.into(),
        validity_duration: Some(1),
        validity_unit: Some(TimespanUnit::Year),
        user_id: 1,
        notify_user: None,
        system_generated_password: false,
        cert_password: None,
        cert_type: Some(CertificateType::TLSClient),
        usage_limit: None,
        renew_method: Some(CertificateRenewMethod::None),
        ca_id: Some(intermediate_ca_id),
        key_algorithm: None,
    };
    let response = client
        .post("/certificates")
        .header(ContentType::JSON)
        .body(serde_json::to_string(&cert_request)?)
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::BadRequest);

    let response = client.get("/certificates/ca/1/crl").dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    let crl_der = response.into_bytes().await.unwrap();
    let (_, crl) = CertificateRevocationList::from_der(&crl_der)?;
    let expected_serial = openssl::bn::BigNum::from_slice(&serial)?;
    assert!(crl.iter_revoked_certificates().any(|revoked| {
        openssl::bn::BigNum::from_slice(revoked.raw_serial())
            .is_ok_and(|revoked_serial| revoked_serial == expected_serial)
    }));

    let certificate = client.create_client_cert(None, None, None).await?;
    assert_eq!(certificate.ca_id, 1);

    let current_chain = X509::stack_from_pem(&client.download_cert("ca").await?)?;
    assert_eq!(current_chain.len(), 1);
    assert_eq!(current_chain[0].to_pem()?, client.download_cert("ca/1").await?);

    Ok(())
}

#[tokio::test]
async fn test_create_certificate_with_second_ca() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    client.create_second_ca().await?;
    let certificate = client.create_client_cert(None, None, None).await?;
    assert_eq!(certificate.ca_id, 2);

    let certificate = client.create_client_cert(None, None, Some(1)).await?;
    assert_eq!(certificate.ca_id, 1);

    Ok(())
}

#[tokio::test]
async fn test_create_certificate_with_short_lived_ca() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;

    let cert_req = CreateUserCertificateRequest {
        cert_name: TEST_CLIENT_CERT_NAME.into(),
        validity_duration: Some(3),
        validity_unit: Some(TimespanUnit::Year),
        user_id: 1,
        notify_user: None,
        system_generated_password: false,
        cert_password: None,
        cert_type: Some(CertificateType::TLSClient),
        usage_limit: None,
        renew_method: Some(CertificateRenewMethod::Renew),
        ca_id: None,
        key_algorithm: None,
    };

    let request = client
        .post("/certificates")
        .header(ContentType::JSON)
        .body(serde_json::to_string(&cert_req)?);
    let response = request.dispatch().await;

    assert_eq!(response.status(), Status::BadRequest);

    Ok(())
}

#[tokio::test]
async fn test_settings() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    let mut settings = client.get_settings().await?;
    assert_eq!(settings["common"]["password_rule"], 0);

    settings["common"]["password_rule"] = Value::Number(2.into());

    client.put_settings(settings).await?;

    settings = client.get_settings().await?;
    assert_eq!(settings["common"]["password_rule"], 2);

    Ok(())
}

#[tokio::test]
async fn test_create_ssh_ca() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    client.create_ssh_ca().await?;
    client.download_current_ssh_ca().await?;
    let cas = client.get_all_ca().await?;
    let ca = cas.get(1).unwrap();

    let now = get_timestamp_ms(0);

    assert_eq!(ca.id, 2);
    assert_eq!(ca.name, TEST_SSH_CA_NAME.into());
    assert!(now > ca.created_on && ca.created_on > now - 10000 /* 10 seconds */);
    assert_eq!(ca.ca_type, CAType::SSH);
    Ok(())
}

#[tokio::test]
async fn test_create_ssh_client_certificate() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    client.create_ssh_ca().await?;
    let cert = client.create_ssh_client_cert().await?;

    let now = get_timestamp_ms(0);
    let valid_until = get_timestamp_ms(1);

    assert_eq!(cert.id, 1);
    assert_eq!(cert.name, TEST_SSH_CLIENT_CERT_NAME.into());
    assert!(now > cert.created_on && cert.created_on > now - 10000 /* 10 seconds */);
    assert!(valid_until > cert.valid_until && cert.valid_until > valid_until - 10000 /* 10 seconds */);
    assert_eq!(cert.certificate_type, CertificateType::SSHClient);
    assert_eq!(cert.user_id, 1);
    assert_eq!(cert.renew_method , CertificateRenewMethod::Notify);
    assert_eq!(cert.ca_id, 2);
    Ok(())
}

#[tokio::test]
async fn test_download_ssh_client_certificate() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    client.create_ssh_ca().await?;
    let _ = client.create_ssh_client_cert().await?;

    // Download SSH public CA key
    let request = client.get("/certificates/ca/ssh/download");
    let response = request.dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    let Some(ca_data) = response.into_bytes().await else {
        return Err(anyhow::anyhow!("No SSH CA public key"))
    };

    // Download SSH client certificate
    let request = client.get("/certificates/1/download");
    let response = request.dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    let Some(client_data) = response.into_bytes().await else {
        return Err(anyhow::anyhow!("No SSH client certificate"))
    };

    let ca_str = String::from_utf8(ca_data)?;
    let ca = ssh_key::PublicKey::from_openssh(&ca_str)?;

    let (cert, _) = extract_ssh_cert_key_bundle(&client_data)?;

    assert_eq!(cert.cert_type(), CertType::User);

    let now: u64 = get_timestamp_s(0) as u64;
    let valid_until: u64 = get_timestamp_s(1) as u64;
    assert!(now >= cert.valid_after() && cert.valid_after() >= now - 10 /* 10 seconds */);
    assert!(valid_until >= cert.valid_before() && cert.valid_before() >= valid_until - 10 /* 10 seconds */);

    assert_eq!(cert.valid_principals(), vec!["test.example.com".to_string()]);
    let fingerprint = ca.fingerprint(Default::default());
    assert!(cert.validate(vec![&fingerprint]).is_ok());

    Ok(())
}

#[tokio::test]
async fn test_revocation_and_crl() -> Result<()> {
    let client = VaulTLSClient::new_with_cert().await;
    client.create_server_cert().await?;

    let request = client
        .get("/certificates/1/download");
    let response = request.dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    let Some(ref client_cert_p12) = response.into_bytes().await else { return Err(anyhow::anyhow!("No body")) };

    // Revoke certificate
    let request = client.post(formatcp!("/certificates/1/revoke"));
    let response = request.dispatch().await;
    assert_eq!(response.status(), Status::Ok);

    // Check CRL
    let request = client.get(formatcp!("/certificates/ca/1/crl"));
    let response = request.dispatch().await;
    assert_eq!(response.status(), Status::Ok);

    let crl_data = response.into_bytes().await.unwrap();
    
    // Parse CRL and verify revoked serial
    let (_, crl) = CertificateRevocationList::from_der(&crl_data)?;
    
    // Get actual serial number from original cert to compare
    let p12 = Pkcs12::from_der(client_cert_p12)?;
    let p12_parsed = p12.parse2(TEST_PASSWORD)?;
    let openssl_cert = p12_parsed.cert.unwrap();
    let serial_bn = openssl_cert.serial_number().to_bn()?;

    let revoked_certs: Vec<&RevokedCertificate> =  crl.iter_revoked_certificates().collect();
    assert_eq!(revoked_certs.len(), 1);

    let revoked_cert = revoked_certs[0];

    let revoked_serial_bn = openssl::bn::BigNum::from_slice(revoked_cert.raw_serial())?;
    assert_eq!(revoked_serial_bn, serial_bn);

    let after = OffsetDateTime::now_utc();
    let before = after.checked_sub(10.seconds()).unwrap();
    assert!(revoked_cert.revocation_date.to_datetime() <= after);
    assert!(revoked_cert.revocation_date.to_datetime() >= before);
    println!("{:?}", revoked_cert);

    // --- Perform actual validation of the revoked cert ---

    // Download CA cert
    let request = client.get("/certificates/ca/download");
    let response = request.dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    let ca_cert_pem = response.into_bytes().await.unwrap();

    // Download Server cert
    let request = client.get("/certificates/2/download");
    let response = request.dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    let server_cert_p12 = response.into_bytes().await.unwrap();

    // Try to establish connection with revoked client cert AND CRL
    // This MUST fail
    let result = establish_tls_connection(&ca_cert_pem, client_cert_p12, &server_cert_p12, Some(&crl_data)).await;
    assert!(result.is_err(), "TLS connection should have failed due to revoked certificate");

    // Double check: connection WITHOUT CRL should still work (if we don't check for revocation)
    let result = establish_tls_connection(&ca_cert_pem, client_cert_p12, &server_cert_p12, None).await;
    assert!(result.is_ok(), "TLS connection should have succeeded when CRL is not provided");

    Ok(())
}

#[tokio::test]
async fn test_download_renews_stale_crl() -> Result<()> {
    let client = VaulTLSClient::new_with_cert().await;
    let response = client.post("/certificates/1/revoke").dispatch().await;
    assert_eq!(response.status(), Status::Ok);

    let crl_info = async || -> Result<(i64, i64, usize)> {
        let response = client.get("/certificates/ca/1/crl").dispatch().await;
        assert_eq!(response.status(), Status::Ok);
        let crl_der = response.into_bytes().await.unwrap();
        let (_, crl) = CertificateRevocationList::from_der(&crl_der)?;
        let next_update = crl.next_update().ok_or_else(|| anyhow!("CRL has no nextUpdate"))?.timestamp();
        Ok((crl.crl_number().unwrap().try_into()?, next_update, crl.iter_revoked_certificates().count()))
    };

    let (crl_number, _, _) = crl_info().await?;
    assert_eq!(crl_info().await?.0, crl_number, "a fresh CRL must not be re-signed on download");

    // Shorter than the hourly renewal check could keep fresh
    let mut settings = client.get_settings().await?;
    settings["common"]["crl_next_update_hours"] = Value::from(1);
    let response = client.put("/settings").header(ContentType::JSON).body(serde_json::to_string(&settings)?).dispatch().await;
    assert_eq!(response.status(), Status::BadRequest);

    // With a longer validity, less than half of it remains on the current CRL, so it counts as stale
    settings["common"]["crl_next_update_hours"] = Value::from(1000);
    client.put_settings(settings).await?;

    let (renewed_number, next_update, revoked) = crl_info().await?;
    assert_eq!(renewed_number, crl_number + 1);
    assert!(next_update >= OffsetDateTime::now_utc().unix_timestamp() + 999 * 3600);
    assert_eq!(revoked, 1);
    assert_eq!(crl_info().await?.0, renewed_number);

    Ok(())
}

#[tokio::test]
async fn test_crl_pem() -> Result<()> {
    let client = VaulTLSClient::new_with_cert().await;

    // Revoke certificate to ensure CRL has content
    let request = client.post(formatcp!("/certificates/1/revoke"));
    let response = request.dispatch().await;
    assert_eq!(response.status(), Status::Ok);

    // Check CRL in PEM format
    let request = client.get("/certificates/ca/1/crl?format=pem");
    let response = request.dispatch().await;
    assert_eq!(response.status(), Status::Ok);

    let crl_pem_data = response.into_bytes().await.unwrap();

    // Parse PEM CRL using openssl to ensure it's valid
    let crl = openssl::x509::X509Crl::from_pem(&crl_pem_data)?;
    
    // Check that it contains at least one revoked certificate
    let revoked = crl.get_revoked();
    assert!(revoked.is_some());
    assert_eq!(revoked.unwrap().len(), 1);

    Ok(())
}

async fn establish_tls_connection(
    ca_cert_pem: &[u8],
    client_cert_p12: &[u8],
    server_cert_p12: &[u8],
    crl_der: Option<&[u8]>,
) -> Result<()> {
    let crypto = rustls::crypto::aws_lc_rs::default_provider();
    let _ = crypto.install_default();

    // Parse the CA certificate
    let ca_x509 = X509::from_pem(ca_cert_pem)?;

    // Create root cert store
    let mut root_store = rustls::RootCertStore::empty();
    root_store.add(CertificateDer::from(ca_x509.to_der()?))?;

    let mut verifier_builder = WebPkiClientVerifier::builder(root_store.clone().into());
    if let Some(crl) = crl_der {
        verifier_builder = verifier_builder.with_crls(vec![rustls::pki_types::CertificateRevocationListDer::from(crl.to_vec())]);
    }
    let verifier = verifier_builder.allow_unauthenticated().build().expect("failed to build client verifier");

    // Parse client certificate and private key from PKCS12
    let client_p12 = Pkcs12::from_der(client_cert_p12)?;
    let client_p12_parsed = client_p12.parse2(TEST_PASSWORD)?;
    let client_cert_der = client_p12_parsed.cert.unwrap().to_der()?;
    let client_key_pem = client_p12_parsed.pkey.unwrap().private_key_to_pem_pkcs8()?;

    // Parse server certificate and private key from PKCS12
    let server_p12 = Pkcs12::from_der(server_cert_p12)?;
    let server_p12_parsed = server_p12.parse2(TEST_PASSWORD)?;
    let server_cert_der = server_p12_parsed.cert.unwrap().to_der()?;
    let server_key_pem = server_p12_parsed.pkey.unwrap().private_key_to_pem_pkcs8()?;

    // Configure Server
    let server_config = Arc::new(ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![CertificateDer::from(server_cert_der)], PrivateKeyDer::from_pem_slice(&server_key_pem)?)?);

    // Configure Client
    let client_config = Arc::new(ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_client_auth_cert(vec![CertificateDer::from(client_cert_der)], PrivateKeyDer::from_pem_slice(&client_key_pem)?)?);

    let (client_stream, server_stream) = duplex(1024);

    let acceptor = TlsAcceptor::from(server_config);
    let connector = TlsConnector::from(client_config);

    let server_task = tokio::spawn(async move {
        let mut received = String::new();
        let mut stream = acceptor.accept(server_stream).await?;
        stream.read_to_string(&mut received).await?;
        assert_eq!(received, TEST_MESSAGE);
        Ok::<(), anyhow::Error>(())
    });

    let mut stream = connector.connect("localhost".try_into()?, client_stream).await?;
    stream.write_all(TEST_MESSAGE.as_ref()).await?;
    stream.flush().await?;
    sleep(Duration::from_millis(1)).await;
    stream.shutdown().await?;
    server_task.await??;

    Ok(())
}

#[tokio::test]
async fn test_ssh_revocation_and_krl() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    client.create_ssh_ca().await?;
    let _ = client.create_ssh_client_cert().await?;

    // Download SSH certificate to get serial
    let request = client.get("/certificates/1/download");
    let response = request.dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    let zip_data = response.into_bytes().await.unwrap();
    
    let reader = std::io::Cursor::new(zip_data);
    let mut zip = zip::ZipArchive::new(reader)?;
    let mut cert_file = zip.by_name(&format!("{}.pub", TEST_SSH_CLIENT_CERT_NAME))?;
    let mut cert_bytes = Vec::new();
    use std::io::Read;
    cert_file.read_to_end(&mut cert_bytes)?;
    let cert_str = String::from_utf8_lossy(&cert_bytes);
    let ssh_cert = ssh_key::Certificate::from_openssh(&cert_str)?;
    let serial = ssh_cert.serial();

    // Revoke SSH certificate
    let request = client.post("/certificates/1/revoke");
    let response = request.dispatch().await;
    assert_eq!(response.status(), Status::Ok);

    // Check KRL
    let request = client.get("/certificates/ca/2/crl");
    let response = request.dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    let krl_data = response.into_bytes().await.unwrap();

    assert!(krl_data.starts_with(b"SSHKRL"));
    // Minimal verification that serial is in KRL
    let serial_bytes = serial.to_be_bytes();
    assert!(krl_data.windows(serial_bytes.len()).any(|window| window == serial_bytes));

    let mut krl_path = temp_dir();
    krl_path.push(format!("krl-{}.krl", 2));
    fs::write(&krl_path, &krl_data)?;

    let mut cert_path = temp_dir();
    cert_path.push(format!("ssh-{}.pub", 1));
    fs::write(&cert_path, cert_bytes)?;

    let output = Command::new("ssh-keygen")
        .arg("-Q") // Query the KRL
        .arg("-f")
        .arg(krl_path.as_path())
        .arg(cert_path.as_path())
        .output()?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(1));
    assert!(stdout.contains("REVOKED"));

    Ok(())
}

async fn import_root_and_intermediate(client: &VaulTLSClient) -> Result<(i64, i64, X509, X509)> {
    let root_key = openssl::pkey::PKey::from_rsa(openssl::rsa::Rsa::generate(2048)?)?;
    let mut root_name_builder = openssl::x509::X509NameBuilder::new()?;
    root_name_builder.append_entry_by_text("CN", "Imported Test Root")?;
    let root_name = root_name_builder.build();
    let mut root_builder = X509::builder()?;
    root_builder.set_version(2)?;
    root_builder.set_subject_name(&root_name)?;
    root_builder.set_issuer_name(&root_name)?;
    root_builder.set_pubkey(&root_key)?;
    let root_not_before = openssl::asn1::Asn1Time::days_from_now(0)?;
    let root_not_after = openssl::asn1::Asn1Time::days_from_now(365)?;
    root_builder.set_not_before(&root_not_before)?;
    root_builder.set_not_after(&root_not_after)?;
    root_builder.append_extension(openssl::x509::extension::BasicConstraints::new().critical().ca().build()?)?;
    root_builder.append_extension(openssl::x509::extension::KeyUsage::new().critical().key_cert_sign().crl_sign().build()?)?;
    root_builder.sign(&root_key, openssl::hash::MessageDigest::sha256())?;
    let root_cert = root_builder.build();

    let root_response = client.post("/certificates/ca/import")
        .header(ContentType::JSON)
        .body(serde_json::json!({
            "cert": String::from_utf8(root_cert.to_pem()?)?,
            "key": String::from_utf8(root_key.private_key_to_pem_pkcs8()?)?,
            "format": "pem"
        }).to_string())
        .dispatch().await;
    assert_eq!(root_response.status(), Status::Ok);
    let root_ca_id: i64 = serde_json::from_str(&root_response.into_string().await.unwrap())?;

    let intermediate_key = openssl::pkey::PKey::from_rsa(openssl::rsa::Rsa::generate(2048)?)?;
    let mut intermediate_name_builder = openssl::x509::X509NameBuilder::new()?;
    intermediate_name_builder.append_entry_by_text("CN", "Imported Test Intermediate")?;
    let intermediate_name = intermediate_name_builder.build();
    let mut intermediate_builder = X509::builder()?;
    intermediate_builder.set_version(2)?;
    intermediate_builder.set_subject_name(&intermediate_name)?;
    intermediate_builder.set_issuer_name(root_cert.subject_name())?;
    intermediate_builder.set_pubkey(&intermediate_key)?;
    let intermediate_not_before = openssl::asn1::Asn1Time::days_from_now(0)?;
    let intermediate_not_after = openssl::asn1::Asn1Time::days_from_now(180)?;
    intermediate_builder.set_not_before(&intermediate_not_before)?;
    intermediate_builder.set_not_after(&intermediate_not_after)?;
    intermediate_builder.append_extension(openssl::x509::extension::BasicConstraints::new().critical().ca().build()?)?;
    intermediate_builder.append_extension(openssl::x509::extension::KeyUsage::new().critical().key_cert_sign().crl_sign().build()?)?;
    intermediate_builder.sign(&root_key, openssl::hash::MessageDigest::sha256())?;
    let intermediate_cert = intermediate_builder.build();

    let intermediate_response = client.post("/certificates/ca/import")
        .header(ContentType::JSON)
        .body(serde_json::json!({
            "cert": String::from_utf8(intermediate_cert.to_pem()?)?,
            "key": String::from_utf8(intermediate_key.private_key_to_pem_pkcs8()?)?,
            "format": "pem",
            "parent_id": root_ca_id
        }).to_string())
        .dispatch().await;
    assert_eq!(intermediate_response.status(), Status::Ok);
    let intermediate_ca_id: i64 = serde_json::from_str(&intermediate_response.into_string().await.unwrap())?;
    Ok((root_ca_id, intermediate_ca_id, root_cert, intermediate_cert))
}

#[tokio::test]
async fn test_import_intermediate_ca_with_parent_id() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    let (root_ca_id, intermediate_ca_id, root_cert, intermediate_cert) = import_root_and_intermediate(&client).await?;

    let cas = client.get_all_ca().await?;
    let intermediate_ca = cas.iter().find(|ca| ca.id == intermediate_ca_id).expect("Imported intermediate CA not found");
    assert_eq!(intermediate_ca.parent_id, Some(root_ca_id));
    let root_public_key = root_cert.public_key()?;
    assert!(intermediate_cert.verify(&root_public_key)?);

    Ok(())
}

/// A self-signed CA with an SKI, which renewing its CRL needs.
fn build_ca_to_import(subject: &[(&str, &str)]) -> Result<(X509, openssl::pkey::PKey<openssl::pkey::Private>)> {
    let pkey = openssl::pkey::PKey::from_rsa(openssl::rsa::Rsa::generate(2048)?)?;
    let mut name_builder = openssl::x509::X509NameBuilder::new()?;
    for (field, value) in subject {
        name_builder.append_entry_by_text(field, value)?;
    }
    let name = name_builder.build();

    let mut builder = X509::builder()?;
    builder.set_version(2)?;
    builder.set_subject_name(&name)?;
    builder.set_issuer_name(&name)?;
    builder.set_pubkey(&pkey)?;
    builder.set_not_before(&*openssl::asn1::Asn1Time::days_from_now(0)?)?;
    builder.set_not_after(&*openssl::asn1::Asn1Time::days_from_now(365)?)?;
    builder.append_extension(openssl::x509::extension::BasicConstraints::new().ca().build()?)?;
    let ski = openssl::x509::extension::SubjectKeyIdentifier::new().build(&builder.x509v3_context(None, None))?;
    builder.append_extension(ski)?;
    builder.sign(&pkey, openssl::hash::MessageDigest::sha256())?;
    Ok((builder.build(), pkey))
}

#[tokio::test]
async fn test_ca_import_with_crl_extraction() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;

    let (cert, pkey) = build_ca_to_import(&[("CN", "Import Test CA")])?;
    let cert_pem = String::from_utf8(cert.to_pem()?)?;
    let key_pem = String::from_utf8(pkey.private_key_to_pem_pkcs8()?)?;

    // Create a CRL with a specific CRL number using rcgen since openssl-rust is painful here
    let now = OffsetDateTime::now_utc();
    let revoked_serials: Vec<Vec<u8>> = vec![vec![0x01, 0x23], vec![0x45, 0x67, 0x89]];
    let crl_params = |key_pem: &str| -> Result<String> {
        let crl_params = rcgen::CertificateRevocationListParams {
            this_update: now,
            next_update: now + time::Duration::days(30),
            crl_number: rcgen::SerialNumber::from(123u64),
            issuing_distribution_point: None,
            revoked_certs: revoked_serials.iter().map(|serial| rcgen::RevokedCertParams {
                serial_number: rcgen::SerialNumber::from(serial.clone()),
                revocation_time: now - time::Duration::days(1),
                reason_code: None,
                invalidity_date: None,
            }).collect(),
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        };
        let key_pair = rcgen::KeyPair::from_pem(key_pem)?;
        let ca_cert_der = rustls_pki_types::CertificateDer::from(cert.to_der()?);
        let issuer = rcgen::Issuer::from_ca_cert_der(&ca_cert_der, key_pair)?;
        Ok(crl_params.signed_by(&issuer)?.pem()?)
    };
    let import = async |crl_pem: String| {
        let payload = serde_json::json!({
            "cert": cert_pem,
            "key": key_pem,
            "crl": crl_pem,
            "format": "pem"
        });
        client.post("/certificates/ca/import")
            .body(payload.to_string())
            .header(ContentType::JSON)
            .dispatch().await
    };

    // A CRL that the imported CA did not sign must not add revocations
    let other_key = openssl::pkey::PKey::from_rsa(openssl::rsa::Rsa::generate(2048)?)?;
    let forged_crl = crl_params(&String::from_utf8(other_key.private_key_to_pem_pkcs8()?)?)?;
    assert_eq!(import(forged_crl).await.status(), Status::BadRequest);

    let response = import(crl_params(&key_pem)?).await;
    assert_eq!(response.status(), Status::Ok);
    let imported_ca_id: i64 = serde_json::from_str(&response.into_string().await.unwrap())?;

    // 3. Verify CRL number in DB
    let cas = client.get_all_ca().await?;
    let imported_ca = cas.iter().find(|ca| ca.id == imported_ca_id).expect("Imported CA not found");
    
    assert_eq!(imported_ca.crl_number, 123);

    // The imported CRL is served as DER even though it was uploaded as PEM
    let mut serials: Vec<Vec<u8>> = client.get_crl_serials(imported_ca_id).await?.iter().map(|serial| serial.to_vec()).collect();
    serials.sort();
    assert_eq!(serials, revoked_serials);

    // Make the imported CRL stale, so the download re-signs it from the revocations table
    let mut settings = client.get_settings().await?;
    settings["common"]["crl_next_update_hours"] = Value::from(2000);
    client.put_settings(settings).await?;
    let mut serials: Vec<Vec<u8>> = client.get_crl_serials(imported_ca_id).await?.iter().map(|serial| serial.to_vec()).collect();
    serials.sort();
    assert_eq!(serials, revoked_serials);
    let cas = client.get_all_ca().await?;
    assert_eq!(cas.iter().find(|ca| ca.id == imported_ca_id).unwrap().crl_number, 124);

    Ok(())
}

#[tokio::test]
async fn test_ca_import_with_crl_text_dump() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    let (cert, pkey) = build_ca_to_import(&[("CN", "Text Dump CA")])?;

    let now = OffsetDateTime::now_utc();
    let crl_params = rcgen::CertificateRevocationListParams {
        this_update: now,
        next_update: now + time::Duration::days(30),
        crl_number: rcgen::SerialNumber::from(5u64),
        issuing_distribution_point: None,
        revoked_certs: vec![rcgen::RevokedCertParams {
            serial_number: rcgen::SerialNumber::from(vec![0x42]),
            revocation_time: now - time::Duration::days(1),
            reason_code: None,
            invalidity_date: None,
        }],
        key_identifier_method: rcgen::KeyIdMethod::Sha256,
    };
    let key_pair = rcgen::KeyPair::from_pem(&String::from_utf8(pkey.private_key_to_pem_pkcs8()?)?)?;
    let issuer = rcgen::Issuer::from_ca_cert_der(&rustls_pki_types::CertificateDer::from(cert.to_der()?), key_pair)?;
    // As printed by `openssl crl -text`
    let crl_text = format!(
        "Certificate Revocation List (CRL):\n        Version 2 (0x1)\n        Issuer: CN=Text Dump CA\n{}",
        crl_params.signed_by(&issuer)?.pem()?
    );

    let payload = serde_json::json!({
        "cert": String::from_utf8(cert.to_pem()?)?,
        "key": String::from_utf8(pkey.private_key_to_pem_pkcs8()?)?,
        "crl": crl_text,
        "format": "pem"
    });
    let response = client.post("/certificates/ca/import").body(payload.to_string()).header(ContentType::JSON).dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    let imported_ca_id: i64 = serde_json::from_str(&response.into_string().await.unwrap())?;

    let serials: Vec<Vec<u8>> = client.get_crl_serials(imported_ca_id).await?.iter().map(|serial| serial.to_vec()).collect();
    assert_eq!(serials, vec![vec![0x42]]);

    Ok(())
}

#[tokio::test]
async fn test_crl_not_signed_when_issuer_name_cannot_be_reproduced() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    // The usual AD CS layout: rcgen keeps only one DC
    let (cert, pkey) = build_ca_to_import(&[("DC", "com"), ("DC", "example"), ("CN", "AD CS CA")])?;
    let payload = serde_json::json!({
        "cert": String::from_utf8(cert.to_pem()?)?,
        "key": String::from_utf8(pkey.private_key_to_pem_pkcs8()?)?,
        "format": "pem"
    });
    let response = client.post("/certificates/ca/import").body(payload.to_string()).header(ContentType::JSON).dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    let imported_ca_id: i64 = serde_json::from_str(&response.into_string().await.unwrap())?;

    // Without a stored CRL, the download has to sign one, which must fail instead of serving a wrong issuer
    let response = client.get(format!("/certificates/ca/{imported_ca_id}/crl")).dispatch().await;
    assert_ne!(response.status(), Status::Ok);

    Ok(())
}

#[tokio::test]
async fn test_user_cert_import() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;

    // 1. Create a PKCS#12 file manually using openssl
    let rsa = openssl::rsa::Rsa::generate(2048)?;
    let pkey = openssl::pkey::PKey::from_rsa(rsa)?;
    let mut name_builder = openssl::x509::X509NameBuilder::new()?;
    name_builder.append_entry_by_text("CN", "Imported User Cert")?;
    let name = name_builder.build();

    let mut builder = X509::builder()?;
    builder.set_version(2)?;
    builder.set_subject_name(&name)?;
    builder.set_issuer_name(&name)?; // Self-signed for simplicity in test
    builder.set_pubkey(&pkey)?;
    let not_before = openssl::asn1::Asn1Time::days_from_now(0)?;
    let not_after = openssl::asn1::Asn1Time::days_from_now(365)?;
    builder.set_not_before(&not_before)?;
    builder.set_not_after(&not_after)?;
    builder.sign(&pkey, openssl::hash::MessageDigest::sha256())?;
    let cert = builder.build();

    let p12_password = "test-password";
    let p12 = Pkcs12::builder()
        .name("Imported User Cert")
        .cert(&cert)
        .pkey(&pkey)
        .build2(p12_password)?;
    let p12_der = p12.to_der()?;
    let p12_base64 = BASE64_STANDARD.encode(&p12_der);

    // 2. Import via API
    let payload = serde_json::json!({
        "p12": p12_base64,
        "password": p12_password,
        "user_id": 1,
        "ca_id": 1,
        "renew_method": 0, // None
        "cert_type": 0,    // TLSClient
        "format": "der"
    });

    let response = client.post("/certificates/import")
        .body(payload.to_string())
        .header(ContentType::JSON)
        .dispatch().await;

    assert_eq!(response.status(), Status::Ok);
    let imported_cert: Certificate = serde_json::from_str(&response.into_string().await.unwrap())?;

    assert_eq!(imported_cert.name.cn, "Imported User Cert");
    assert_eq!(imported_cert.user_id, 1);
    assert_eq!(imported_cert.ca_id, 1);

    // 3. Verify it's in the list
    let certs = client.get_certificates().await?;
    assert!(certs.iter().any(|c| c.id == imported_cert.id));

    Ok(())
}

#[tokio::test]
async fn test_deleted_revoked_certificate_stays_on_crl() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    let deleted_cert = client.create_client_cert(None, None, None).await?;
    let other_cert = client.create_client_cert(None, None, None).await?;

    let response = client.post(format!("/certificates/{}/revoke", deleted_cert.id)).dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    let revoked_at = client.get_certificates().await?.iter().find(|c| c.id == deleted_cert.id).unwrap().revoked_at;
    assert!(revoked_at.is_some());

    // Revoking again publishes the CRL again and keeps the revocation time
    sleep(Duration::from_secs(1)).await;
    let response = client.post(format!("/certificates/{}/revoke", deleted_cert.id)).dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    assert_eq!(client.get_certificates().await?.iter().find(|c| c.id == deleted_cert.id).unwrap().revoked_at, revoked_at);
    let deleted_serials = client.get_crl_serials(1).await?;
    assert_eq!(deleted_serials.len(), 1);

    let response = client.delete(format!("/certificates/{}", deleted_cert.id)).dispatch().await;
    assert_eq!(response.status(), Status::Ok);

    // Revoking another certificate re-signs the CRL, which must still list the deleted one
    let response = client.post(format!("/certificates/{}/revoke", other_cert.id)).dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    let serials = client.get_crl_serials(1).await?;
    assert_eq!(serials.len(), 2);
    assert!(serials.contains(&deleted_serials[0]));

    Ok(())
}


#[tokio::test]
async fn test_revoke_ca_does_not_persist_when_parent_crl_fails() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    // The imported root has no SKI extension, so signing its CRL fails
    let (_, intermediate_ca_id, _, _) = import_root_and_intermediate(&client).await?;

    let response = client.post(format!("/certificates/ca/{intermediate_ca_id}/revoke")).dispatch().await;
    assert_ne!(response.status(), Status::Ok);

    let cas = client.get_all_ca().await?;
    let intermediate_ca = cas.iter().find(|ca| ca.id == intermediate_ca_id).unwrap();
    assert!(intermediate_ca.revoked_at.is_none(), "CA must not be marked revoked when its parent CRL could not be updated");

    Ok(())
}

#[tokio::test]
async fn test_deleted_revoked_intermediate_ca_stays_on_parent_crl() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    let intermediate_ca_id = client.create_intermediate_ca("Intermediate CA to delete").await?;
    let intermediate_pem = client.download_tls_ca_by_id(intermediate_ca_id).await?;
    let (_, intermediate_cert) = X509Certificate::from_der(&intermediate_pem.contents)?;
    let intermediate_serial = openssl::bn::BigNum::from_slice(&intermediate_cert.tbs_certificate.serial.to_bytes_be())?;

    let response = client.post(format!("/certificates/ca/{intermediate_ca_id}/revoke")).dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    let response = client.delete(format!("/certificates/ca/{intermediate_ca_id}")).dispatch().await;
    assert_eq!(response.status(), Status::Ok);

    // Revoking a certificate of the root re-signs its CRL, which must still list the deleted intermediate
    let leaf = client.create_client_cert(None, None, Some(1)).await?;
    let response = client.post(format!("/certificates/{}/revoke", leaf.id)).dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    let serials = client.get_crl_serials(1).await?;
    assert_eq!(serials.len(), 2);
    assert!(serials.contains(&intermediate_serial));

    Ok(())
}

#[tokio::test]
async fn test_revoke_certificate_of_revoked_ca_fails() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    let intermediate_ca_id = client.create_intermediate_ca("Intermediate CA with frozen CRL").await?;
    let leaf = client.create_client_cert(None, None, Some(intermediate_ca_id)).await?;

    let response = client.post(format!("/certificates/ca/{intermediate_ca_id}/revoke")).dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    let crl_number_before = client.get_all_ca().await?.iter().find(|ca| ca.id == intermediate_ca_id).unwrap().crl_number;

    let response = client.post(format!("/certificates/{}/revoke", leaf.id)).dispatch().await;
    assert_eq!(response.status(), Status::BadRequest);

    let certs = client.get_certificates().await?;
    assert!(certs.iter().find(|c| c.id == leaf.id).unwrap().revoked_at.is_none());
    assert_eq!(client.get_all_ca().await?.iter().find(|ca| ca.id == intermediate_ca_id).unwrap().crl_number, crl_number_before);

    Ok(())
}

#[tokio::test]
async fn test_renewal_prefers_successor_ca() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    let (status, successor_id) = client.create_tls_ca("Successor CA", 5, TimespanUnit::Year, None, Some(1)).await?;
    assert_eq!(status, Status::Ok);
    let successor_id = successor_id.unwrap();
    assert_eq!(client.get_all_ca().await?.iter().find(|ca| ca.id == successor_id).unwrap().predecessor_id, Some(1));

    let old_cert = client.create_expiring_client_cert(1).await?;
    client.run_expiry_check().await;

    let certs = client.get_certificates().await?;
    assert_eq!(certs.len(), 2);
    let new_cert = certs.iter().find(|c| c.id != old_cert.id).unwrap();
    assert_eq!(new_cert.ca_id, successor_id);
    assert!(new_cert.renewal_error.is_none());
    let old_cert = certs.iter().find(|c| c.id == old_cert.id).unwrap();
    assert_eq!(old_cert.renew_method, CertificateRenewMethod::None);

    Ok(())
}

#[tokio::test]
async fn test_renewal_uses_own_ca_without_successor() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    // A newer CA that is not linked as successor must never be used
    client.create_second_ca().await?;

    let old_cert = client.create_expiring_client_cert(1).await?;
    client.run_expiry_check().await;

    let certs = client.get_certificates().await?;
    assert_eq!(certs.len(), 2);
    let new_cert = certs.iter().find(|c| c.id != old_cert.id).unwrap();
    assert_eq!(new_cert.ca_id, 1);

    Ok(())
}

#[tokio::test]
async fn test_renewal_rejected_when_own_ca_too_short_and_no_successor() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    // Renewed certificates are valid for at least 14 days
    let (status, short_ca_id) = client.create_tls_ca("Short CA", 10, TimespanUnit::Day, None, None).await?;
    assert_eq!(status, Status::Ok);
    let short_ca_id = short_ca_id.unwrap();
    // The latest CA must not be used as fallback
    client.create_second_ca().await?;

    let old_cert = client.create_expiring_client_cert(short_ca_id).await?;
    client.run_expiry_check().await;

    let certs = client.get_certificates().await?;
    assert_eq!(certs.len(), 1);
    let cert = &certs[0];
    assert_eq!(cert.id, old_cert.id);
    assert_eq!(cert.renew_method, CertificateRenewMethod::Renew);
    let renewal_error = cert.renewal_error.clone().expect("renewal failure must be recorded");
    assert!(renewal_error.contains("successor"));

    // A repeated failure keeps the recorded failure
    client.run_expiry_check().await;
    let certs = client.get_certificates().await?;
    assert_eq!(certs.len(), 1);
    assert_eq!(certs[0].renewal_error.as_deref(), Some(renewal_error.as_str()));

    // Linking a successor fixes the renewal
    let (status, successor_id) = client.create_tls_ca("Successor CA", 5, TimespanUnit::Year, None, Some(short_ca_id)).await?;
    assert_eq!(status, Status::Ok);
    client.run_expiry_check().await;
    let certs = client.get_certificates().await?;
    assert_eq!(certs.len(), 2);
    let new_cert = certs.iter().find(|c| c.id != old_cert.id).unwrap();
    assert_eq!(new_cert.ca_id, successor_id.unwrap());
    assert!(new_cert.renewal_error.is_none());
    // The warning on the old certificate is cleared
    let old_cert = certs.iter().find(|c| c.id == old_cert.id).unwrap();
    assert!(old_cert.renewal_error.is_none());

    Ok(())
}

#[tokio::test]
async fn test_renewal_skips_revoked_successor() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    // Setup CA (1) -> intermediate B (revoked) -> C
    let root_id = client.create_tls_ca("Root CA", 10, TimespanUnit::Year, None, None).await?.1.expect("CA should be created");
    let revoked_id = client.create_tls_ca("Revoked successor", 5, TimespanUnit::Year, Some(root_id), Some(1)).await?.1.expect("CA should be created");
    let successor_id = client.create_tls_ca("Successor of revoked", 6, TimespanUnit::Year, None, Some(revoked_id)).await?.1.expect("CA should be created");
    let response = client.post(format!("/certificates/ca/{revoked_id}/revoke")).dispatch().await;
    assert_eq!(response.status(), Status::Ok);

    let old_cert = client.create_expiring_client_cert(1).await?;
    client.run_expiry_check().await;

    let certs = client.get_certificates().await?;
    let new_cert = certs.iter().find(|c| c.id != old_cert.id).expect("certificate must be renewed");
    assert_eq!(new_cert.ca_id, successor_id);

    Ok(())
}

#[tokio::test]
async fn test_delete_ca_relinks_successor() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    // Setup CA (1) -> B -> C, then B is deleted
    let middle_id = client.create_tls_ca("Middle CA", 5, TimespanUnit::Year, None, Some(1)).await?.1.expect("CA should be created");
    let successor_id = client.create_tls_ca("Last CA", 6, TimespanUnit::Year, None, Some(middle_id)).await?.1.expect("CA should be created");

    let response = client.delete(format!("/certificates/ca/{middle_id}")).dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    let cas = client.get_all_ca().await?;
    assert!(cas.iter().all(|ca| ca.id != middle_id));
    assert_eq!(cas.iter().find(|ca| ca.id == successor_id).unwrap().predecessor_id, Some(1));

    let old_cert = client.create_expiring_client_cert(1).await?;
    client.run_expiry_check().await;
    let certs = client.get_certificates().await?;
    let new_cert = certs.iter().find(|c| c.id != old_cert.id).expect("certificate must be renewed");
    assert_eq!(new_cert.ca_id, successor_id);

    Ok(())
}

#[tokio::test]
async fn test_set_predecessor_of_existing_ca() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    let replacement_id = client.create_tls_ca("Replacement CA", 5, TimespanUnit::Year, None, None).await?.1.expect("CA should be created");

    assert_eq!(client.set_ca_predecessor(replacement_id, 1).await, Status::Ok);
    assert_eq!(client.get_all_ca().await?.iter().find(|ca| ca.id == replacement_id).unwrap().predecessor_id, Some(1));
    // A predecessor can only be set once
    assert_eq!(client.set_ca_predecessor(replacement_id, 1).await, Status::BadRequest);
    // The setup CA expires first, so it cannot succeed the replacement, which also rules out a cycle
    assert_eq!(client.set_ca_predecessor(1, replacement_id).await, Status::BadRequest);

    let old_cert = client.create_expiring_client_cert(1).await?;
    client.run_expiry_check().await;
    let certs = client.get_certificates().await?;
    let new_cert = certs.iter().find(|c| c.id != old_cert.id).expect("certificate must be renewed");
    assert_eq!(new_cert.ca_id, replacement_id);

    Ok(())
}

fn curve_of(cert: &X509) -> Nid {
    cert.public_key().unwrap().ec_key().unwrap().group().curve_name().unwrap()
}

fn p12_leaf(p12: &[u8]) -> Result<X509> {
    Pkcs12::from_der(p12)?.parse2(TEST_PASSWORD)?.cert.ok_or(anyhow!("No certificate in PKCS#12"))
}

fn key_algorithm_ca_request(name: &str, key_algorithm: Option<KeyAlgorithm>) -> CreateCARequest {
    CreateCARequest {
        ca_name: name.into(),
        ca_type: CAType::TLS,
        // Longer than the one-year certificates, shorter than the two-year root
        validity_duration: Some(18),
        validity_unit: Some(TimespanUnit::Month),
        parent_id: Some(1),
        predecessor_id: None,
        key_algorithm,
    }
}

#[tokio::test]
async fn test_p384_root_ca_issues_p384_certificates() -> Result<()> {
    // The setup root defaults to P-384
    let client = VaulTLSClient::new_authenticated().await;

    // Certificates without an explicit key algorithm inherit P-384 from the CA
    client.create_client_cert(None, Some(TEST_PASSWORD.to_string()), None).await?;
    client.create_server_cert().await?;

    let ca_pem = client.download_cert("ca").await?;
    let ca = X509::from_pem(&ca_pem)?;
    assert_eq!(curve_of(&ca), Nid::SECP384R1);
    assert_eq!(ca.signature_algorithm().object().nid(), Nid::ECDSA_WITH_SHA384);

    let client_p12 = client.download_cert("1").await?;
    let server_p12 = client.download_cert("2").await?;
    let leaf = p12_leaf(&client_p12)?;
    assert_eq!(curve_of(&leaf), Nid::SECP384R1);
    assert_eq!(leaf.signature_algorithm().object().nid(), Nid::ECDSA_WITH_SHA384);

    let (status, intermediate_id) = client.create_ca(&key_algorithm_ca_request("Intermediate", None)).await?;
    assert_eq!(status, Status::Ok);
    let intermediate = X509::from_pem(&client.download_cert(&format!("ca/{}", intermediate_id.unwrap())).await?)?;
    assert_eq!(intermediate.signature_algorithm().object().nid(), Nid::ECDSA_WITH_SHA384);
    assert!(intermediate.verify(ca.public_key()?.as_ref())?);

    establish_tls_connection(&ca_pem, &client_p12, &server_p12, None).await
}

#[tokio::test]
async fn test_intermediate_ca_key_algorithm() -> Result<()> {
    let client = VaulTLSClient::new_authenticated_with_key_algorithm(KeyAlgorithm::EcdsaP256).await;

    let (status, default_id) = client.create_ca(&key_algorithm_ca_request("Default Intermediate", None)).await?;
    assert_eq!(status, Status::Ok);
    let (status, p256_id) = client.create_ca(&key_algorithm_ca_request("P-256 Intermediate", Some(KeyAlgorithm::EcdsaP256))).await?;
    assert_eq!(status, Status::Ok);

    let root = X509::from_pem(&client.download_cert("ca/1").await?)?;
    let default_ca = X509::from_pem(&client.download_cert(&format!("ca/{}", default_id.unwrap())).await?)?;
    let p256_ca = X509::from_pem(&client.download_cert(&format!("ca/{}", p256_id.unwrap())).await?)?;
    assert_eq!(curve_of(&default_ca), Nid::SECP384R1);
    assert_eq!(curve_of(&p256_ca), Nid::X9_62_PRIME256V1);
    // The digest follows the P-256 issuer, not the P-384 subject key
    assert_eq!(default_ca.signature_algorithm().object().nid(), Nid::ECDSA_WITH_SHA256);
    assert!(default_ca.verify(root.public_key()?.as_ref())?);

    // A leaf under the P-256 intermediate inherits P-256
    let cert = client.create_client_cert(None, Some(TEST_PASSWORD.to_string()), p256_id).await?;
    let leaf = p12_leaf(&client.download_cert(&cert.id.to_string()).await?)?;
    assert_eq!(curve_of(&leaf), Nid::X9_62_PRIME256V1);
    assert_eq!(leaf.signature_algorithm().object().nid(), Nid::ECDSA_WITH_SHA256);
    assert!(leaf.verify(p256_ca.public_key()?.as_ref())?);

    Ok(())
}

#[tokio::test]
async fn test_client_cert_key_algorithm_kept_on_renewal() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;

    // P-256 certificate under the default P-384 CA, expiring so it gets renewed
    let cert_req = CreateUserCertificateRequest {
        cert_name: TEST_CLIENT_CERT_NAME.into(),
        validity_duration: Some(1),
        validity_unit: Some(TimespanUnit::Day),
        user_id: 1,
        notify_user: None,
        system_generated_password: false,
        cert_password: Some(TEST_PASSWORD.to_string()),
        cert_type: Some(CertificateType::TLSClient),
        usage_limit: None,
        renew_method: Some(CertificateRenewMethod::Renew),
        ca_id: Some(1),
        key_algorithm: Some(KeyAlgorithm::EcdsaP256),
    };
    let response = client
        .post("/certificates")
        .header(ContentType::JSON)
        .body(serde_json::to_string(&cert_req)?)
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let old_cert: Certificate = serde_json::from_str(&response.into_string().await.unwrap())?;

    let old_leaf = p12_leaf(&client.download_cert(&old_cert.id.to_string()).await?)?;
    assert_eq!(curve_of(&old_leaf), Nid::X9_62_PRIME256V1);
    assert_eq!(old_leaf.signature_algorithm().object().nid(), Nid::ECDSA_WITH_SHA384);

    client.run_expiry_check().await;
    let certs = client.get_certificates().await?;
    let new_cert = certs.iter().find(|c| c.id != old_cert.id).expect("certificate must be renewed");
    let new_leaf = p12_leaf(&client.download_cert(&new_cert.id.to_string()).await?)?;
    assert_eq!(curve_of(&new_leaf), Nid::X9_62_PRIME256V1);

    Ok(())
}

#[tokio::test]
async fn test_server_certificate_ip_sans_survive_renewal() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    let cert_req = CreateUserCertificateRequest {
        cert_name: TEST_SERVER_CERT_NAME.into(),
        validity_duration: Some(1),
        validity_unit: Some(TimespanUnit::Day),
        user_id: 1,
        notify_user: None,
        system_generated_password: false,
        cert_password: Some(TEST_PASSWORD.to_string()),
        cert_type: Some(CertificateType::TLSServer),
        usage_limit: Some(vec!["router.home.lan".to_string(), "192.168.1.1".to_string(), "2001:db8::1".to_string()]),
        renew_method: Some(CertificateRenewMethod::Renew),
        ca_id: None,
        key_algorithm: None,
    };
    let response = client
        .post("/certificates")
        .header(ContentType::JSON)
        .body(serde_json::to_string(&cert_req)?)
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let old_cert: Certificate = serde_json::from_str(&response.into_string().await.unwrap())?;

    client.run_expiry_check().await;
    let certs = client.get_certificates().await?;
    let new_cert = certs.iter().find(|c| c.id != old_cert.id).expect("Certificate was not renewed");

    for id in [old_cert.id, new_cert.id] {
        let cert_der = client.download_cert_as_p12(&id.to_string()).await?;
        let (_, cert_x509) = X509Certificate::from_der(&cert_der)?;
        let san = cert_x509.subject_alternative_name()?.expect("No SAN extension");
        let names: Vec<String> = san.value.general_names.iter().map(|name| name.to_string()).collect();
        assert_eq!(names, ["DNSName(router.home.lan)", "IPAddress(c0:a8:01:01)", "IPAddress(20:01:0d:b8:00:00:00:00:00:00:00:00:00:00:00:01)"]);
    }

    Ok(())
}
