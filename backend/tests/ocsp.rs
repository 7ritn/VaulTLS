//! A test binary of its own, as `VAULTLS_OCSP_URL` applies to the whole process.
//! That OCSP is off without it is tested in the integration tests.
#[allow(dead_code, clippy::needless_question_mark)]
mod common;

use std::env;
use std::sync::Once;
use anyhow::{anyhow, Result};
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use openssl::asn1::Asn1Time;
use openssl::hash::MessageDigest;
use openssl::ocsp::{OcspCertId, OcspCertStatus, OcspFlag, OcspRequest, OcspResponse, OcspResponseStatus};
use openssl::pkey::{PKey, Private};
use openssl::stack::Stack;
use openssl::x509::{X509, X509NameBuilder, X509Req};
use openssl::x509::extension::{BasicConstraints, SubjectKeyIdentifier};
use openssl::x509::store::X509StoreBuilder;
use rocket::http::{ContentType, Status};
use vaultls::certs::tls_cert::{issue_cert_from_csr, parse_ca};
use vaultls::data::enums::{DataFormat, KeyAlgorithm};
use x509_parser::asn1_rs::Any;
use x509_parser::prelude::{FromDer, GeneralName, ParsedExtension, X509Certificate};
use yasna::Tag;
use yasna::models::ObjectIdentifier;
use crate::common::constants::TEST_PASSWORD;
use crate::common::test_client::VaulTLSClient;

/// The trailing slash must not end up as `//` in the certificates
fn enable_ocsp() {
    static ENABLE: Once = Once::new();
    ENABLE.call_once(|| unsafe { env::set_var("VAULTLS_OCSP_URL", "http://dummy-ocsp/"); });
}

async fn new_client() -> VaulTLSClient {
    enable_ocsp();
    VaulTLSClient::new_authenticated().await
}

async fn ca_cert(client: &VaulTLSClient, id: i64) -> Result<X509> {
    Ok(X509::from_der(&client.download_tls_ca_by_id(id).await?.contents)?)
}

async fn new_leaf(client: &VaulTLSClient, ca_id: i64) -> Result<(i64, X509)> {
    let id = client.create_client_cert(None, Some(TEST_PASSWORD.to_string()), Some(ca_id)).await?.id;
    Ok((id, X509::from_der(&client.download_cert_as_p12(&id.to_string()).await?)?))
}

fn request(cert: &X509, issuer: &X509, digest: MessageDigest) -> Result<Vec<u8>> {
    let mut request = OcspRequest::new()?;
    request.add_id(OcspCertId::from_cert(digest, cert, issuer)?)?;
    Ok(request.to_der()?)
}

/// The openssl crate cannot add a nonce, so append the extension to the TBSRequest.
fn with_nonce(request: &[u8], nonce: &[u8]) -> Vec<u8> {
    let (_, request) = Any::from_der(request).unwrap();
    let (_, tbs_request) = Any::from_der(request.data).unwrap();
    let (_, request_list) = Any::from_der(tbs_request.data).unwrap();
    assert_eq!(request_list.data.len() + 2, tbs_request.data.len());
    yasna::construct_der(|writer| writer.write_sequence(|writer| {
        writer.next().write_sequence(|writer| {
            writer.next().write_der(tbs_request.data);
            writer.next().write_tagged(Tag::context(2), |writer| writer.write_sequence(|writer| {
                writer.next().write_sequence(|writer| {
                    writer.next().write_oid(&ObjectIdentifier::from_slice(&[1, 3, 6, 1, 5, 5, 7, 48, 1, 2]));
                    writer.next().write_bytes(&yasna::construct_der(|writer| writer.write_bytes(nonce)));
                });
            }));
        });
    }))
}

async fn post(client: &VaulTLSClient, ca_id: i64, request: &[u8]) -> Result<Vec<u8>> {
    let response = client.post(format!("/ocsp/{ca_id}"))
        .header(ContentType::new("application", "ocsp-request"))
        .body(request)
        .dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    assert_eq!(response.content_type(), Some(ContentType::new("application", "ocsp-response")));
    response.into_bytes().await.ok_or_else(|| anyhow!("No body"))
}

async fn get(client: &VaulTLSClient, ca_id: i64, encoded: &str) -> Result<Vec<u8>> {
    let response = client.get(format!("/ocsp/{ca_id}/{encoded}")).dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    assert_eq!(response.content_type(), Some(ContentType::new("application", "ocsp-response")));
    response.into_bytes().await.ok_or_else(|| anyhow!("No body"))
}

/// Verifies the response with only the issuer as trust anchor, and returns the status of the certificate.
fn verified_status(response: &[u8], cert: &X509, issuer: &X509, digest: MessageDigest) -> Result<OcspCertStatus> {
    let response = OcspResponse::from_der(response)?;
    assert_eq!(response.status(), OcspResponseStatus::SUCCESSFUL);
    let basic = response.basic()?;

    let mut certs = Stack::new()?;
    certs.push(issuer.clone())?;
    let mut store = X509StoreBuilder::new()?;
    store.add_cert(issuer.clone())?;
    // An intermediate issuer is not self-signed
    store.set_flags(openssl::x509::verify::X509VerifyFlags::PARTIAL_CHAIN)?;
    basic.verify(&certs, &store.build(), OcspFlag::empty())?;

    let cert_id = OcspCertId::from_cert(digest, cert, issuer)?;
    let status = basic.find_status(&cert_id).ok_or_else(|| anyhow!("No status for the certificate"))?;
    status.check_validity(5, Some(5))?;
    let next_update = status.next_update().ok_or_else(|| anyhow!("No nextUpdate"))?.to_string();
    let now = chrono::Utc::now().timestamp();
    let in_an_hour = (now - 5..=now).map(|time| Ok(Asn1Time::from_unix(time + 3600)?.to_string())).collect::<Result<Vec<_>>>()?;
    assert!(in_an_hour.contains(&next_update), "{next_update}");
    Ok(status.status)
}

fn error_status(response: &[u8]) -> Result<OcspResponseStatus> {
    Ok(OcspResponse::from_der(response)?.status())
}

async fn status(client: &VaulTLSClient, ca_id: i64, cert: &X509, issuer: &X509) -> Result<OcspCertStatus> {
    let sha1 = MessageDigest::sha1();
    verified_status(&post(client, ca_id, &request(cert, issuer, sha1)?).await?, cert, issuer, sha1)
}

async fn revoke(client: &VaulTLSClient, path: &str) {
    assert_eq!(client.post(format!("/certificates/{path}/revoke")).dispatch().await.status(), Status::Ok);
}

fn ocsp_uris(cert_der: &[u8]) -> Result<Vec<String>> {
    let (_, cert) = X509Certificate::from_der(cert_der)?;
    Ok(cert.extensions().iter().filter_map(|extension| match extension.parsed_extension() {
        ParsedExtension::AuthorityInfoAccess(aia) => Some(aia),
        _ => None,
    }).flat_map(|aia| &aia.accessdescs).map(|description| {
        assert_eq!(description.access_method.to_id_string(), "1.3.6.1.5.5.7.48.1");
        match description.access_location {
            GeneralName::URI(uri) => uri.to_string(),
            ref name => panic!("Unexpected name {name}"),
        }
    }).collect())
}

fn build_ca(cn: &str, key: &PKey<Private>, digest: MessageDigest) -> Result<X509> {
    let mut name_builder = X509NameBuilder::new()?;
    name_builder.append_entry_by_text("CN", cn)?;
    let name = name_builder.build();
    let mut builder = X509::builder()?;
    builder.set_version(2)?;
    builder.set_subject_name(&name)?;
    builder.set_issuer_name(&name)?;
    builder.set_pubkey(key)?;
    builder.set_not_before(&*Asn1Time::days_from_now(0)?)?;
    builder.set_not_after(&*Asn1Time::days_from_now(730)?)?;
    builder.append_extension(BasicConstraints::new().ca().build()?)?;
    let ski = SubjectKeyIdentifier::new().build(&builder.x509v3_context(None, None))?;
    builder.append_extension(ski)?;
    builder.sign(key, digest)?;
    Ok(builder.build())
}

async fn import_ca(client: &VaulTLSClient, cert: &X509, key: &PKey<Private>) -> Result<i64> {
    let response = client.post("/certificates/ca/import")
        .header(ContentType::JSON)
        .body(serde_json::json!({
            "cert": String::from_utf8(cert.to_pem()?)?,
            "key": String::from_utf8(key.private_key_to_pem_pkcs8()?)?,
            "format": "pem"
        }).to_string())
        .dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    Ok(serde_json::from_str(&response.into_string().await.unwrap())?)
}

/// Checks a good and a revoked certificate over GET and POST, with both hashes, with and without nonce.
async fn check_good_and_revoked(client: &VaulTLSClient, ca_id: i64) -> Result<()> {
    let issuer = ca_cert(client, ca_id).await?;
    let (_, good) = new_leaf(client, ca_id).await?;
    let (revoked_id, revoked) = new_leaf(client, ca_id).await?;
    revoke(client, &revoked_id.to_string()).await;

    // Encoded with `//`, `+` and `=`, which must survive the path
    let nonce = [[0xff; 28].as_slice(), &[0xfb, 0xef, 0xbe, 0xfb]].concat();
    for (cert, expected) in [(&good, OcspCertStatus::GOOD), (&revoked, OcspCertStatus::REVOKED)] {
        for digest in [MessageDigest::sha1(), MessageDigest::sha256()] {
            let plain = request(cert, &issuer, digest)?;
            for (request, nonce) in [(plain.clone(), None), (with_nonce(&plain, &nonce), Some(&nonce))] {
                let encoded = BASE64_STANDARD.encode(&request);
                if nonce.is_some() {
                    assert!(encoded.contains("//"));
                }
                let percent_encoded = encoded.replace('/', "%2F").replace('+', "%2B").replace('=', "%3D");
                for response in [
                    post(client, ca_id, &request).await?,
                    get(client, ca_id, &encoded).await?,
                    get(client, ca_id, &percent_encoded).await?,
                ] {
                    assert_eq!(verified_status(&response, cert, &issuer, digest)?, expected);
                    let returned_nonce = response.windows(nonce.map_or(1, |nonce| nonce.len()))
                        .any(|window| nonce.is_some_and(|nonce| window == nonce.as_slice()));
                    assert_eq!(returned_nonce, nonce.is_some());
                }
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn test_ocsp_p256_and_p384() -> Result<()> {
    enable_ocsp();
    for algorithm in [KeyAlgorithm::EcdsaP256, KeyAlgorithm::EcdsaP384] {
        let client = VaulTLSClient::new_authenticated_with_key_algorithm(algorithm).await;
        check_good_and_revoked(&client, 1).await?;
    }
    Ok(())
}

#[tokio::test]
async fn test_ocsp_imported_rsa_and_ed25519_ca() -> Result<()> {
    let client = new_client().await;
    let rsa = PKey::from_rsa(openssl::rsa::Rsa::generate(2048)?)?;
    let ca_id = import_ca(&client, &build_ca("RSA CA", &rsa, MessageDigest::sha256())?, &rsa).await?;
    check_good_and_revoked(&client, ca_id).await?;

    let ed25519 = PKey::generate_ed25519()?;
    let ca_id = import_ca(&client, &build_ca("Ed25519 CA", &ed25519, MessageDigest::null())?, &ed25519).await?;
    check_good_and_revoked(&client, ca_id).await?;
    Ok(())
}

#[tokio::test]
async fn test_deleted_revoked_certificate_stays_revoked() -> Result<()> {
    let client = new_client().await;
    let issuer = ca_cert(&client, 1).await?;
    let (id, cert) = new_leaf(&client, 1).await?;
    assert_eq!(status(&client, 1, &cert, &issuer).await?, OcspCertStatus::GOOD);

    revoke(&client, &id.to_string()).await;
    assert_eq!(status(&client, 1, &cert, &issuer).await?, OcspCertStatus::REVOKED);
    assert_eq!(client.delete(format!("/certificates/{id}")).dispatch().await.status(), Status::Ok);
    assert_eq!(status(&client, 1, &cert, &issuer).await?, OcspCertStatus::REVOKED);
    Ok(())
}

#[tokio::test]
async fn test_revoked_intermediate_ca_is_revoked_at_parent() -> Result<()> {
    let client = new_client().await;
    let root = ca_cert(&client, 1).await?;
    let intermediate_id = client.create_intermediate_ca("Intermediate CA").await?;
    let intermediate = ca_cert(&client, intermediate_id).await?;
    let (_, leaf) = new_leaf(&client, intermediate_id).await?;
    assert_eq!(status(&client, 1, &intermediate, &root).await?, OcspCertStatus::GOOD);
    assert_eq!(status(&client, intermediate_id, &leaf, &intermediate).await?, OcspCertStatus::GOOD);

    revoke(&client, &format!("ca/{intermediate_id}")).await;
    assert_eq!(status(&client, 1, &intermediate, &root).await?, OcspCertStatus::REVOKED);
    let response = post(&client, intermediate_id, &request(&leaf, &intermediate, MessageDigest::sha1())?).await?;
    assert_eq!(error_status(&response)?, OcspResponseStatus::UNAUTHORIZED);
    Ok(())
}

#[tokio::test]
async fn test_other_issuer_is_unknown() -> Result<()> {
    let client = new_client().await;
    client.create_second_ca().await?;
    let first = ca_cert(&client, 1).await?;
    let (id, cert) = new_leaf(&client, 1).await?;
    revoke(&client, &id.to_string()).await;

    // Ask the second CA about a certificate of the first
    let sha256 = MessageDigest::sha256();
    let response = OcspResponse::from_der(&post(&client, 2, &request(&cert, &first, sha256)?).await?)?.basic()?;
    let status = response.find_status(&*OcspCertId::from_cert(sha256, &cert, &first)?).unwrap().status;
    assert_eq!(status, OcspCertStatus::UNKNOWN);

    // SHA-384 is not supported in a CertID, so the issuer cannot be recognized
    let sha384 = MessageDigest::sha384();
    let response = post(&client, 1, &request(&cert, &first, sha384)?).await?;
    assert_eq!(verified_status(&response, &cert, &first, sha384)?, OcspCertStatus::UNKNOWN);

    // One response can cover several certificates
    let (_, other) = new_leaf(&client, 1).await?;
    let mut both = OcspRequest::new()?;
    both.add_id(OcspCertId::from_cert(sha256, &cert, &first)?)?;
    both.add_id(OcspCertId::from_cert(sha256, &other, &first)?)?;
    let response = post(&client, 1, &both.to_der()?).await?;
    assert_eq!(verified_status(&response, &cert, &first, sha256)?, OcspCertStatus::REVOKED);
    assert_eq!(verified_status(&response, &other, &first, sha256)?, OcspCertStatus::GOOD);
    Ok(())
}

#[tokio::test]
async fn test_unauthorized() -> Result<()> {
    let client = new_client().await;
    let issuer = ca_cert(&client, 1).await?;
    let (_, cert) = new_leaf(&client, 1).await?;
    let request = request(&cert, &issuer, MessageDigest::sha1())?;

    // Neither an unknown CA nor an SSH CA can answer
    client.create_ssh_ca().await?;
    for ca_id in [2, 99] {
        assert_eq!(error_status(&post(&client, ca_id, &request).await?)?, OcspResponseStatus::UNAUTHORIZED);
    }

    let key = PKey::from_rsa(openssl::rsa::Rsa::generate(2048)?)?;
    let other_key = PKey::from_rsa(openssl::rsa::Rsa::generate(2048)?)?;
    let ca_id = import_ca(&client, &build_ca("Wrong key", &key, MessageDigest::sha256())?, &other_key).await?;
    assert_eq!(error_status(&post(&client, ca_id, &request).await?)?, OcspResponseStatus::UNAUTHORIZED);
    Ok(())
}

#[tokio::test]
async fn test_malformed_request() -> Result<()> {
    let client = new_client().await;
    let issuer = ca_cert(&client, 1).await?;
    let (_, cert) = new_leaf(&client, 1).await?;
    let request = request(&cert, &issuer, MessageDigest::sha1())?;

    for body in [
        vec![],
        b"not an OCSP request".to_vec(),
        request[..request.len() - 1].to_vec(),
        vec![0x30; 5000],
        with_nonce(&request, &[]),
        with_nonce(&request, &[1; 129]),
    ] {
        assert_eq!(error_status(&post(&client, 1, &body).await?)?, OcspResponseStatus::MALFORMED_REQUEST);
        let encoded = BASE64_STANDARD.encode(&body);
        assert_eq!(error_status(&get(&client, 1, &encoded).await?)?, OcspResponseStatus::MALFORMED_REQUEST);
    }
    for encoded in ["%", "%ff%fe", "MEI*", &"A".repeat(20000)] {
        assert_eq!(error_status(&get(&client, 1, encoded).await?)?, OcspResponseStatus::MALFORMED_REQUEST);
    }
    Ok(())
}

#[tokio::test]
async fn test_new_certificates_name_the_responder() -> Result<()> {
    let client = new_client().await;
    let root = ca_cert(&client, 1).await?;
    assert!(ocsp_uris(&root.to_der()?)?.is_empty());

    let intermediate_id = client.create_intermediate_ca("Intermediate CA").await?;
    let intermediate = ca_cert(&client, intermediate_id).await?;
    assert_eq!(ocsp_uris(&intermediate.to_der()?)?, ["http://dummy-ocsp/ocsp/1"]);

    let (_, leaf) = new_leaf(&client, intermediate_id).await?;
    assert_eq!(ocsp_uris(&leaf.to_der()?)?, [format!("http://dummy-ocsp/ocsp/{intermediate_id}")]);

    client.create_server_cert().await?;
    let server_id = client.get_certificates().await?.iter().map(|cert| cert.id).max().unwrap();
    let server_cert = client.download_cert_as_p12(&server_id.to_string()).await?;
    assert_eq!(ocsp_uris(&server_cert)?, [format!("http://dummy-ocsp/ocsp/{intermediate_id}")]);
    Ok(())
}

#[test]
fn test_acme_certificates_name_the_responder() -> Result<()> {
    enable_ocsp();
    let ca_key = PKey::from_rsa(openssl::rsa::Rsa::generate(2048)?)?;
    let ca_cert = build_ca("ACME CA", &ca_key, MessageDigest::sha256())?;
    let mut ca = parse_ca(&ca_cert.to_der()?, &ca_key.private_key_to_der()?, DataFormat::DER, 0)?;
    ca.id = 7;

    let mut csr = X509Req::builder()?;
    csr.set_pubkey(&ca_key)?;
    csr.sign(&ca_key, MessageDigest::sha256())?;
    let (cert_pem, _, _) = issue_cert_from_csr(&csr.build().to_der()?, &ca, 1, &["acme.example.com".to_string()])?;
    assert_eq!(ocsp_uris(&X509::from_pem(&cert_pem)?.to_der()?)?, ["http://dummy-ocsp/ocsp/7"]);
    Ok(())
}
