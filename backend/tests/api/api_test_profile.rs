use crate::common::constants::*;
use crate::common::test_client::VaulTLSClient;
use anyhow::Result;
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use openssl::asn1::Asn1Time;
use openssl::hash::MessageDigest;
use openssl::pkcs12::Pkcs12;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::x509::{X509, X509NameBuilder};
use plist::{Dictionary, Value as Plist};
use rocket::http::{ContentType, Status};
use serde_json::Value;
use vaultls::certs::common::Certificate;
use vaultls::data::api::{CreateUserCertificateRequest, IsSetupResponse};
use vaultls::data::enums::{CertificateType, TimespanUnit};

const PKCS12: &str = "com.apple.security.pkcs12";
const ROOT: &str = "com.apple.security.root";
const INTERMEDIATE: &str = "com.apple.security.pkcs1";

impl VaulTLSClient {
    async fn set_profiles(&self, minimal: bool, complete: bool) -> Result<()> {
        let mut settings = self.get_settings().await?;
        settings["common"]["apple_profile_minimal"] = Value::Bool(minimal);
        settings["common"]["apple_profile_complete"] = Value::Bool(complete);
        self.put_settings(settings).await
    }

    async fn profile_status(&self, cert_id: i64, query: &str) -> Status {
        self.get(format!("/certificates/{cert_id}/profile{query}")).dispatch().await.status()
    }

    async fn download_profile(&self, cert_id: i64, variant: &str) -> Result<Dictionary> {
        let response = self.get(format!("/certificates/{cert_id}/profile?variant={variant}")).dispatch().await;
        assert_eq!(response.status(), Status::Ok);
        let content_types: Vec<_> = response.headers().get("Content-Type").collect();
        assert_eq!(content_types, ["application/x-apple-aspen-config"]);
        let cache_control: Vec<_> = response.headers().get("Cache-Control").collect();
        assert_eq!(cache_control, ["no-store"]);

        let body = response.into_bytes().await.unwrap();
        Ok(Plist::from_reader_xml(body.as_slice())?.into_dictionary().expect("Profile is not a dictionary"))
    }

    async fn create_named_cert(&self, name: &str, password: &str) -> Result<Certificate> {
        let request = CreateUserCertificateRequest {
            cert_name: name.into(),
            validity_duration: Some(1),
            validity_unit: Some(TimespanUnit::Day),
            user_id: 1,
            notify_user: None,
            system_generated_password: false,
            cert_password: Some(password.to_string()),
            cert_type: Some(CertificateType::TLSClient),
            usage_limit: None,
            renew_method: None,
            ca_id: None,
            key_algorithm: None,
        };
        let response = self.post("/certificates").header(ContentType::JSON).body(serde_json::to_string(&request)?).dispatch().await;
        assert_eq!(response.status(), Status::Ok);
        Ok(serde_json::from_str(&response.into_string().await.unwrap())?)
    }

    async fn import_ca_pem(&self, cert: &X509, key: &PKey<Private>, parent_id: Option<i64>) -> Result<i64> {
        let payload = serde_json::json!({
            "cert": String::from_utf8(cert.to_pem()?)?,
            "key": String::from_utf8(key.private_key_to_pem_pkcs8()?)?,
            "format": "pem",
            "parent_id": parent_id
        });
        let response = self.post("/certificates/ca/import").header(ContentType::JSON).body(payload.to_string()).dispatch().await;
        assert_eq!(response.status(), Status::Ok);
        Ok(serde_json::from_str(&response.into_string().await.unwrap())?)
    }

    async fn import_client_cert(&self, p12: &[u8], ca_id: i64) -> Result<i64> {
        let payload = serde_json::json!({
            "p12": BASE64_STANDARD.encode(p12),
            "password": TEST_PASSWORD,
            "user_id": 1,
            "ca_id": ca_id,
            "renew_method": 0,
            "cert_type": 0,
            "format": "der"
        });
        let response = self.post("/certificates/import").header(ContentType::JSON).body(payload.to_string()).dispatch().await;
        assert_eq!(response.status(), Status::Ok);
        let cert: Certificate = serde_json::from_str(&response.into_string().await.unwrap())?;
        Ok(cert.id)
    }
}

fn string<'a>(dict: &'a Dictionary, key: &str) -> &'a str {
    dict.get(key).and_then(Plist::as_string).unwrap_or_else(|| panic!("No string {key}"))
}

fn payloads(profile: &Dictionary) -> Vec<&Dictionary> {
    profile.get("PayloadContent").unwrap().as_array().unwrap().iter().map(|payload| payload.as_dictionary().unwrap()).collect()
}

fn payload_types(profile: &Dictionary) -> Vec<&str> {
    payloads(profile).into_iter().map(|payload| string(payload, "PayloadType")).collect()
}

fn payload<'a>(profile: &'a Dictionary, payload_type: &str) -> &'a Dictionary {
    payloads(profile).into_iter().find(|payload| string(payload, "PayloadType") == payload_type).expect("Payload not found")
}

fn content<'a>(profile: &'a Dictionary, payload_type: &str) -> &'a [u8] {
    payload(profile, payload_type).get("PayloadContent").unwrap().as_data().unwrap()
}

/// Builds an RSA certificate, self-signed without an issuer. A CA must not outlive its parent, so pass fewer days down the chain.
fn build_cert(cn: &str, ca: bool, days: u32, issuer: Option<(&X509, &PKey<Private>)>) -> Result<(X509, PKey<Private>)> {
    let key = PKey::from_rsa(Rsa::generate(2048)?)?;
    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_text("CN", cn)?;
    let name = name.build();

    let mut builder = X509::builder()?;
    builder.set_version(2)?;
    builder.set_subject_name(&name)?;
    builder.set_issuer_name(issuer.map_or(&*name, |(cert, _)| cert.subject_name()))?;
    builder.set_pubkey(&key)?;
    builder.set_not_before(&*Asn1Time::days_from_now(0)?)?;
    builder.set_not_after(&*Asn1Time::days_from_now(days)?)?;
    if ca {
        builder.append_extension(openssl::x509::extension::BasicConstraints::new().critical().ca().build()?)?;
    }
    builder.sign(issuer.map_or(&key, |(_, key)| key), MessageDigest::sha256())?;
    Ok((builder.build(), key))
}

fn build_p12(cert: &X509, key: &PKey<Private>) -> Result<Vec<u8>> {
    Ok(Pkcs12::builder().name("Imported").cert(cert).pkey(key).build2(TEST_PASSWORD)?.to_der()?)
}

#[tokio::test]
async fn test_minimal_profile() -> Result<()> {
    let client = VaulTLSClient::new_with_cert().await;

    let profile = client.download_profile(1, "minimal").await?;
    assert_eq!(string(&profile, "PayloadType"), "Configuration");
    assert_eq!(string(&profile, "PayloadDisplayName"), TEST_CLIENT_CERT_NAME);
    assert_eq!(profile.get("PayloadVersion").unwrap().as_signed_integer(), Some(1));
    assert_eq!(payload_types(&profile), [PKCS12]);
    assert!(!payload(&profile, PKCS12).contains_key("Password"));
    assert_eq!(content(&profile, PKCS12), client.download_cert("1").await?);

    Ok(())
}

#[tokio::test]
async fn test_complete_profile() -> Result<()> {
    let client = VaulTLSClient::new_with_cert().await;
    client.set_profiles(true, true).await?;

    let profile = client.download_profile(1, "complete").await?;
    assert_eq!(payload_types(&profile), [PKCS12, ROOT]);
    assert_eq!(string(payload(&profile, PKCS12), "Password"), TEST_PASSWORD);
    assert_eq!(content(&profile, PKCS12), client.download_cert("1").await?);
    assert_eq!(content(&profile, ROOT), client.download_current_tls_ca().await?.contents);

    // An empty password is part of the profile, too
    let cert = client.create_named_cert("No password", "").await?;
    let profile = client.download_profile(cert.id, "complete").await?;
    assert_eq!(string(payload(&profile, PKCS12), "Password"), "");

    Ok(())
}

#[tokio::test]
async fn test_complete_profile_with_intermediate_ca() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    client.set_profiles(true, true).await?;
    let ca_id = client.create_intermediate_ca("Intermediate CA").await?;
    let cert = client.create_client_cert(None, Some(TEST_PASSWORD.to_string()), Some(ca_id)).await?;

    let profile = client.download_profile(cert.id, "complete").await?;
    assert_eq!(payload_types(&profile), [PKCS12, ROOT, INTERMEDIATE]);
    assert_eq!(content(&profile, ROOT), client.download_tls_ca_by_id(1).await?.contents);
    assert_eq!(content(&profile, INTERMEDIATE), client.download_tls_ca_by_id(ca_id).await?.contents);

    let profile = client.download_profile(cert.id, "minimal").await?;
    assert_eq!(payload_types(&profile), [PKCS12]);

    Ok(())
}

#[tokio::test]
async fn test_profile_identifiers() -> Result<()> {
    let client = VaulTLSClient::new_with_cert().await;
    client.set_profiles(true, true).await?;
    client.create_client_cert(None, None, None).await?;

    let first = client.download_profile(1, "complete").await?;
    let second = client.download_profile(1, "complete").await?;
    let minimal = client.download_profile(1, "minimal").await?;
    let other = client.download_profile(2, "complete").await?;

    let ids = |profile: &Dictionary, key: &str| -> Vec<String> {
        std::iter::once(profile).chain(payloads(profile)).map(|dict| string(dict, key).to_string()).collect()
    };
    assert_eq!(ids(&first, "PayloadIdentifier"), ids(&second, "PayloadIdentifier"));
    assert_eq!(string(&first, "PayloadIdentifier"), string(&minimal, "PayloadIdentifier"));
    assert_ne!(string(&first, "PayloadIdentifier"), string(&other, "PayloadIdentifier"));

    let mut identifiers = ids(&first, "PayloadIdentifier");
    identifiers.sort();
    identifiers.dedup();
    assert_eq!(identifiers.len(), 3);

    let mut uuids = ids(&first, "PayloadUUID");
    uuids.extend(ids(&second, "PayloadUUID"));
    uuids.sort();
    uuids.dedup();
    assert_eq!(uuids.len(), 6);

    let other_instance = VaulTLSClient::new_with_cert().await;
    let foreign = other_instance.download_profile(1, "minimal").await?;
    assert_ne!(string(&first, "PayloadIdentifier"), string(&foreign, "PayloadIdentifier"));

    Ok(())
}

#[tokio::test]
async fn test_profile_escapes_name_and_password() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    client.set_profiles(true, true).await?;
    let name = "a\"; <b>&amp;]]> é";
    let password = "p<&>\"'</string>ß";
    let cert = client.create_named_cert(name, password).await?;

    let profile = client.download_profile(cert.id, "complete").await?;
    assert_eq!(string(&profile, "PayloadDisplayName"), name);
    assert_eq!(string(payload(&profile, PKCS12), "Password"), password);

    let response = client.get(format!("/certificates/{}/profile?variant=minimal", cert.id)).dispatch().await;
    assert_eq!(response.headers().get_one("Content-Disposition"), Some("attachment; filename=\"a__ _b__amp____ _.mobileconfig\""));

    // Better no profile than one with a wrong password
    let cert = client.create_named_cert("Control character", "a\u{1}b").await?;
    assert_eq!(client.profile_status(cert.id, "?variant=complete").await, Status::BadRequest);
    assert_eq!(client.profile_status(cert.id, "?variant=minimal").await, Status::Ok);

    Ok(())
}

#[tokio::test]
async fn test_profile_access() -> Result<()> {
    let client = VaulTLSClient::new_with_cert().await;
    client.set_profiles(true, true).await?;
    client.create_user().await?;
    client.create_client_cert(Some(2), Some(TEST_PASSWORD.to_string()), None).await?;
    // Admins can download the certificates of all users
    client.download_profile(2, "complete").await?;

    client.switch_user().await?;
    for variant in ["minimal", "complete"] {
        client.download_profile(2, variant).await?;
        assert_eq!(client.profile_status(1, &format!("?variant={variant}")).await, Status::Forbidden);
    }

    client.logout().await?;
    assert_eq!(client.profile_status(1, "?variant=minimal").await, Status::Unauthorized);

    Ok(())
}

#[tokio::test]
async fn test_profile_settings() -> Result<()> {
    let client = VaulTLSClient::new_with_cert().await;
    let setup_flags = async || -> Result<(bool, bool)> {
        let response = client.get("/server/setup").dispatch().await;
        let setup: IsSetupResponse = serde_json::from_str(&response.into_string().await.unwrap())?;
        Ok((setup.apple_profile_minimal, setup.apple_profile_complete))
    };

    assert_eq!(setup_flags().await?, (true, false));
    assert_eq!(client.profile_status(1, "?variant=minimal").await, Status::Ok);
    assert_eq!(client.profile_status(1, "?variant=complete").await, Status::Forbidden);

    client.set_profiles(false, true).await?;
    assert_eq!(setup_flags().await?, (false, true));
    assert_eq!(client.profile_status(1, "?variant=minimal").await, Status::Forbidden);
    assert_eq!(client.profile_status(1, "?variant=complete").await, Status::Ok);

    // Settings from before this feature get the defaults
    let mut settings = client.get_settings().await?;
    let common = settings["common"].as_object_mut().unwrap();
    assert!(common.remove("apple_profile_minimal").is_some());
    assert!(common.remove("apple_profile_complete").is_some());
    client.put_settings(settings).await?;
    assert_eq!(setup_flags().await?, (true, false));

    Ok(())
}

#[tokio::test]
async fn test_profile_bad_requests() -> Result<()> {
    let client = VaulTLSClient::new_with_cert().await;
    client.set_profiles(true, true).await?;
    for query in ["", "?variant=", "?variant=full"] {
        assert_eq!(client.profile_status(1, query).await, Status::BadRequest, "{query}");
    }

    client.create_server_cert().await?;
    client.create_ssh_ca().await?;
    let ssh_cert = client.create_ssh_client_cert().await?;
    for cert_id in [2, ssh_cert.id] {
        for variant in ["minimal", "complete"] {
            assert_eq!(client.profile_status(cert_id, &format!("?variant={variant}")).await, Status::BadRequest);
        }
    }

    Ok(())
}

#[tokio::test]
async fn test_complete_profile_requires_issuing_ca() -> Result<()> {
    let client = VaulTLSClient::new_authenticated().await;
    client.set_profiles(true, true).await?;

    let (root, root_key) = build_cert("Imported Root", true, 30, None)?;
    let root_id = client.import_ca_pem(&root, &root_key, None).await?;
    let (intermediate, intermediate_key) = build_cert("Imported Intermediate", true, 20, Some((&root, &root_key)))?;
    let intermediate_id = client.import_ca_pem(&intermediate, &intermediate_key, Some(root_id)).await?;
    let orphan_id = client.import_ca_pem(&intermediate, &intermediate_key, None).await?;
    // Same name as the real root, but another key
    let (impostor, impostor_key) = build_cert("Imported Root", true, 30, None)?;
    let impostor_id = client.import_ca_pem(&impostor, &impostor_key, None).await?;

    let (leaf, leaf_key) = build_cert("Imported Leaf", false, 10, Some((&root, &root_key)))?;
    let leaf_p12 = build_p12(&leaf, &leaf_key)?;
    let (chained_leaf, chained_key) = build_cert("Chained Leaf", false, 10, Some((&intermediate, &intermediate_key)))?;
    let chained_p12 = build_p12(&chained_leaf, &chained_key)?;

    let cert_id = client.import_client_cert(&leaf_p12, root_id).await?;
    let profile = client.download_profile(cert_id, "complete").await?;
    assert_eq!(content(&profile, PKCS12), leaf_p12);
    assert_eq!(content(&profile, ROOT), root.to_der()?);

    let cert_id = client.import_client_cert(&chained_p12, intermediate_id).await?;
    let profile = client.download_profile(cert_id, "complete").await?;
    assert_eq!(payload_types(&profile), [PKCS12, ROOT, INTERMEDIATE]);
    assert_eq!(content(&profile, ROOT), root.to_der()?);
    assert_eq!(content(&profile, INTERMEDIATE), intermediate.to_der()?);

    // CA 1 was created during the setup and has another name and key type. The orphan is no root CA.
    for (p12, ca_id) in [(&leaf_p12, 1), (&leaf_p12, impostor_id), (&leaf_p12, intermediate_id), (&chained_p12, root_id), (&chained_p12, orphan_id)] {
        let cert_id = client.import_client_cert(p12, ca_id).await?;
        assert_eq!(client.profile_status(cert_id, "?variant=complete").await, Status::BadRequest, "CA {ca_id}");
        assert_eq!(client.profile_status(cert_id, "?variant=minimal").await, Status::Ok);
    }

    Ok(())
}
