use anyhow::Result;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, BigNumContext};
use openssl::ec::{EcGroup, EcKey};
use openssl::ecdsa::EcdsaSig;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::sha::sha256;
use openssl::sign::Signer;
use openssl::x509::{X509, X509Name, X509Req};
use rocket::http::{ContentType, Status};
use serde_json::{Value, json};
use crate::common::test_client::VaulTLSClient;

pub(crate) const TEST_ACME_DOMAIN: &str = "acme.example.com";

pub(crate) struct AcmeAccount {
    pub(crate) key: PKey<Private>,
    pub(crate) url: String,
}

pub(crate) fn generate_key() -> Result<PKey<Private>> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    Ok(PKey::from_ec_key(EcKey::generate(&group)?)?)
}

pub(crate) fn self_signed_cert(serial: &BigNum, key: &PKey<Private>) -> Result<X509> {
    let mut name = X509Name::builder()?;
    name.append_entry_by_text("CN", "attacker")?;
    let name = name.build();

    let mut builder = X509::builder()?;
    builder.set_version(2)?;
    builder.set_serial_number(&*serial.to_asn1_integer()?)?;
    builder.set_subject_name(&name)?;
    builder.set_issuer_name(&name)?;
    builder.set_not_before(&*Asn1Time::days_from_now(0)?)?;
    builder.set_not_after(&*Asn1Time::days_from_now(1)?)?;
    builder.set_pubkey(key)?;
    builder.sign(key, MessageDigest::sha256())?;
    Ok(builder.build())
}

fn encode_json(value: &Value) -> String {
    URL_SAFE_NO_PAD.encode(value.to_string())
}

fn jwk(key: &PKey<Private>) -> Result<Value> {
    let ec = key.ec_key()?;
    let (mut x, mut y) = (BigNum::new()?, BigNum::new()?);
    ec.public_key().affine_coordinates(ec.group(), &mut x, &mut y, &mut *BigNumContext::new()?)?;
    Ok(json!({
        "crv": "P-256",
        "kty": "EC",
        "x": URL_SAFE_NO_PAD.encode(x.to_vec_padded(32)?),
        "y": URL_SAFE_NO_PAD.encode(y.to_vec_padded(32)?),
    }))
}

impl VaulTLSClient {
    pub(crate) async fn enable_acme(&self) -> Result<()> {
        let mut settings = self.get_settings().await?;
        settings["acme"]["enabled"] = true.into();
        self.put_settings(settings).await
    }

    pub(crate) async fn acme_post(&self, url: &str, payload: &Value, key: &PKey<Private>, kid: Option<&str>) -> Result<(Status, Option<String>, String)> {
        let nonce = self.get("/api/acme/new-nonce").dispatch().await
            .headers().get_one("Replay-Nonce").unwrap().to_string();

        let mut header = json!({ "alg": "ES256", "nonce": nonce, "url": url });
        match kid {
            Some(kid) => header["kid"] = kid.into(),
            None => header["jwk"] = jwk(key)?,
        }
        let (protected, payload) = (encode_json(&header), encode_json(payload));
        let signature = EcdsaSig::sign(&sha256(format!("{protected}.{payload}").as_bytes()), &*key.ec_key()?)?;
        let signature = [signature.r().to_vec_padded(32)?, signature.s().to_vec_padded(32)?].concat();

        let path = &url[url.find("/api/acme/").unwrap()..];
        let response = self.post(path.to_string())
            .header(ContentType::new("application", "jose+json"))
            .body(json!({
                "protected": protected,
                "payload": payload,
                "signature": URL_SAFE_NO_PAD.encode(signature),
            }).to_string())
            .dispatch()
            .await;
        let status = response.status();
        let location = response.headers().get_one("Location").map(str::to_string);
        Ok((status, location, response.into_string().await.unwrap_or_default()))
    }

    async fn acme_directory(&self) -> Result<Value> {
        let response = self.get("/api/acme/directory").dispatch().await;
        assert_eq!(response.status(), Status::Ok);
        Ok(serde_json::from_str(&response.into_string().await.unwrap())?)
    }

    pub(crate) async fn register_acme_account(&self, ca_id: i64) -> Result<AcmeAccount> {
        let response = self.post("/acme/accounts")
            .header(ContentType::JSON)
            .body(json!({
                "name": "test",
                "allowed_domains": [TEST_ACME_DOMAIN],
                "ca_id": ca_id,
                "auto_validate": true,
            }).to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let eab: Value = serde_json::from_str(&response.into_string().await.unwrap())?;

        let key = generate_key()?;
        let directory = self.acme_directory().await?;
        let new_account = directory["newAccount"].as_str().unwrap();

        let protected = encode_json(&json!({ "alg": "HS256", "kid": eab["eab_kid"], "url": new_account }));
        let payload = encode_json(&jwk(&key)?);
        let hmac_key = PKey::hmac(&URL_SAFE_NO_PAD.decode(eab["eab_hmac_key"].as_str().unwrap())?)?;
        let mut signer = Signer::new(MessageDigest::sha256(), &hmac_key)?;
        signer.update(format!("{protected}.{payload}").as_bytes())?;
        let binding = json!({
            "protected": protected,
            "payload": payload,
            "signature": URL_SAFE_NO_PAD.encode(signer.sign_to_vec()?),
        });

        let (status, location, _) = self.acme_post(new_account, &json!({ "externalAccountBinding": binding }), &key, None).await?;
        assert_eq!(status, Status::Created);
        Ok(AcmeAccount { key, url: location.unwrap() })
    }

    pub(crate) async fn issue_acme_cert(&self, account: &AcmeAccount) -> Result<(X509, PKey<Private>)> {
        let post = async |url: &Value, payload: Value| -> Result<String> {
            let (status, _, body) = self.acme_post(url.as_str().unwrap(), &payload, &account.key, Some(&account.url)).await?;
            assert!(status.class().is_success(), "{url}: {status} {body}");
            Ok(body)
        };

        let directory = self.acme_directory().await?;
        let order: Value = serde_json::from_str(&post(&directory["newOrder"], json!({
            "identifiers": [{ "type": "dns", "value": TEST_ACME_DOMAIN }]
        })).await?)?;
        let authz: Value = serde_json::from_str(&post(&order["authorizations"][0], json!({})).await?)?;
        post(&authz["challenges"][0]["url"], json!({})).await?;

        let cert_key = generate_key()?;
        let mut csr = X509Req::builder()?;
        csr.set_pubkey(&cert_key)?;
        csr.sign(&cert_key, MessageDigest::sha256())?;
        let order: Value = serde_json::from_str(&post(&order["finalize"], json!({
            "csr": URL_SAFE_NO_PAD.encode(csr.build().to_der()?)
        })).await?)?;

        let chain = post(&order["certificate"], json!({})).await?;
        Ok((X509::from_pem(chain.as_bytes())?, cert_key))
    }

    pub(crate) async fn acme_revoke(&self, cert: &X509, key: &PKey<Private>, kid: Option<&str>) -> Result<Status> {
        let directory = self.acme_directory().await?;
        let payload = json!({ "certificate": URL_SAFE_NO_PAD.encode(cert.to_der()?) });
        let (status, _, _) = self.acme_post(directory["revokeCert"].as_str().unwrap(), &payload, key, kid).await?;
        Ok(status)
    }
}
