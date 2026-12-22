use std::env;
use anyhow::{anyhow, bail, ensure, Result};
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use openssl::hash::{hash, MessageDigest};
use openssl::pkey::{Id, PKey, Private};
use openssl::sign::Signer;
use openssl::x509::X509;
use rocket::{get, post, routes, Route, State};
use rocket::data::{Data, ToByteUnit};
use rocket::http::ContentType;
use rocket::http::uri::Origin;
use time::{Duration, OffsetDateTime};
use tracing::{debug, warn};
use x509_parser::asn1_rs::Any;
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer;
use yasna::{construct_der, DERWriter, Tag};
use yasna::models::{GeneralizedTime, ObjectIdentifier};
use crate::certs::common::CA;
use crate::data::enums::CAType;
use crate::data::objects::AppState;
use crate::db::VaulTLSDB;

/// A request for a single certificate has about 100 bytes, or 250 with the longest nonce.
const MAX_REQUEST_SIZE: usize = 4096;
const NEXT_UPDATE_HOURS: i64 = 1;
/// RFC 9654: a nonce of any other length must be rejected.
const NONCE_LENGTHS: std::ops::RangeInclusive<usize> = 1..=128;

pub(crate) const OID_AUTHORITY_INFO_ACCESS: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 1, 1];
const OID_AD_OCSP: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 48, 1];
const OID_OCSP_BASIC: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 48, 1, 1];
const OID_OCSP_NONCE: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 48, 1, 2];
const OID_SHA1: &[u64] = &[1, 3, 14, 3, 2, 26];
const OID_SHA256: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 2, 1];

// DER identifier octets
const BOOLEAN: u8 = 0x01;
const INTEGER: u8 = 0x02;
const OCTET_STRING: u8 = 0x04;
const OID: u8 = 0x06;
const SEQUENCE: u8 = 0x30;
const CONTEXT_0: u8 = 0xa0;
const CONTEXT_1: u8 = 0xa1;
const CONTEXT_2: u8 = 0xa2;

/// Unsigned error responses of RFC 6960, section 4.2.1
#[derive(Debug, Clone, Copy, PartialEq)]
enum OcspError {
    MalformedRequest = 1,
    InternalError = 2,
    Unauthorized = 6,
}

struct CertId {
    /// Repeated unchanged in the response
    der: Vec<u8>,
    hash_algorithm: Vec<u8>,
    issuer_name_hash: Vec<u8>,
    issuer_key_hash: Vec<u8>,
    /// Without leading zeros
    serial: Vec<u8>,
}

struct OcspRequest {
    cert_ids: Vec<CertId>,
    nonce: Option<Vec<u8>>,
}

enum CertStatus {
    Good,
    Revoked(i64),
    Unknown,
}

fn ocsp_url() -> Option<String> {
    env::var("VAULTLS_OCSP_URL").ok()
        .map(|url| url.trim_end_matches('/').to_string())
        .filter(|url| !url.is_empty())
}

pub(crate) fn is_enabled() -> bool {
    ocsp_url().is_some()
}

/// The DER value of the Authority Information Access extension for certificates of the given issuer,
/// or `None` if OCSP is not enabled.
pub(crate) fn authority_info_access(issuer_id: i64) -> Result<Option<Vec<u8>>> {
    let Some(base_url) = ocsp_url() else { return Ok(None) };
    let url = format!("{base_url}/ocsp/{issuer_id}");
    ensure!(url.is_ascii(), "VAULTLS_OCSP_URL must only contain ASCII characters");
    Ok(Some(construct_der(|writer| writer.write_sequence(|writer| {
        writer.next().write_sequence(|writer| {
            write_oid(writer.next(), OID_AD_OCSP);
            // uniformResourceIdentifier of GeneralName
            writer.next().write_tagged_implicit(Tag::context(6), |writer| writer.write_ia5_string(&url));
        });
    }))))
}

/// Mounted outside of `/api`, as nginx only passes these routes on the public CRL port.
pub(crate) fn routes() -> Vec<Route> {
    routes![ocsp_post, ocsp_get]
}

#[post("/<ca_id>", data = "<body>")]
async fn ocsp_post(state: &State<AppState>, ca_id: i64, body: Data<'_>) -> Option<(ContentType, Vec<u8>)> {
    if !is_enabled() {
        return None;
    }
    let request = match body.open(MAX_REQUEST_SIZE.bytes()).into_bytes().await {
        Ok(bytes) if bytes.is_complete() => bytes.into_inner(),
        _ => return Some(to_http(Err(OcspError::MalformedRequest))),
    };
    Some(to_http(respond(&state.db, ca_id, &request).await))
}

/// The request is taken from the raw path, as Rocket drops empty segments and base64 can contain `//`.
#[get("/<ca_id>/<_..>")]
async fn ocsp_get(state: &State<AppState>, ca_id: i64, uri: &Origin<'_>) -> Option<(ContentType, Vec<u8>)> {
    if !is_enabled() {
        return None;
    }
    let encoded = uri.path().as_str().splitn(4, '/').nth(3).unwrap_or_default();
    let response = match decode_get_request(encoded) {
        Ok(request) => respond(&state.db, ca_id, &request).await,
        Err(e) => {
            debug!(ca_id, "Malformed OCSP request: {e}");
            Err(OcspError::MalformedRequest)
        }
    };
    Some(to_http(response))
}

fn decode_get_request(encoded: &str) -> Result<Vec<u8>> {
    // Base64 needs 4 characters for 3 bytes, and percent-encoding up to 3 for each of them
    ensure!(encoded.len() <= MAX_REQUEST_SIZE * 4, "Request too large");
    let base64 = rocket::http::RawStr::new(encoded).percent_decode()?;
    let request = BASE64_STANDARD.decode(base64.as_bytes())?;
    ensure!(request.len() <= MAX_REQUEST_SIZE, "Request too large");
    Ok(request)
}

fn to_http(response: Result<Vec<u8>, OcspError>) -> (ContentType, Vec<u8>) {
    let der = response.unwrap_or_else(|error| construct_der(|writer| {
        writer.write_sequence(|writer| writer.next().write_enum(error as i64))
    }));
    (ContentType::new("application", "ocsp-response"), der)
}

async fn respond(db: &VaulTLSDB, ca_id: i64, request: &[u8]) -> Result<Vec<u8>, OcspError> {
    let request = parse_request(request).map_err(|e| {
        debug!(ca_id, "Malformed OCSP request: {e}");
        OcspError::MalformedRequest
    })?;

    let ca = db.get_ca_by_id(ca_id).await.map_err(|_| OcspError::Unauthorized)?;
    if ca.ca_type != CAType::TLS || ca.revoked_at.is_some() {
        return Err(OcspError::Unauthorized);
    }
    let key = signing_key(&ca).map_err(|e| {
        debug!(ca_id, "CA cannot sign OCSP responses: {e}");
        OcspError::Unauthorized
    })?;

    sign_response(db, &ca, &key, request).await.map_err(|e| {
        warn!(ca_id, "Could not create OCSP response: {e}");
        OcspError::InternalError
    })
}

fn signing_key(ca: &CA) -> Result<PKey<Private>> {
    let key = PKey::private_key_from_der(&ca.key)?;
    ensure!(X509::from_der(&ca.cert)?.public_key()?.public_eq(&key), "The key does not match the certificate");
    Ok(key)
}

async fn sign_response(db: &VaulTLSDB, ca: &CA, key: &PKey<Private>, request: OcspRequest) -> Result<Vec<u8>> {
    let (_, cert) = X509Certificate::from_der(&ca.cert)?;
    let subject = cert.subject().as_raw();
    let public_key = &cert.public_key().subject_public_key.data;

    let mut statuses = Vec::with_capacity(request.cert_ids.len());
    for cert_id in &request.cert_ids {
        let status = if !cert_id.names_issuer(subject, public_key)? {
            CertStatus::Unknown
        } else if let Some(revoked_at) = db.get_revocation_time(ca.id, cert_id.serial.clone()).await? {
            CertStatus::Revoked(revoked_at)
        } else {
            CertStatus::Good
        };
        statuses.push(status);
    }

    // Whole seconds, as RFC 5280 does not allow fractions in GeneralizedTime
    let now = OffsetDateTime::now_utc().replace_nanosecond(0)?;
    let next_update = now + Duration::hours(NEXT_UPDATE_HOURS);
    let key_hash = hash(MessageDigest::sha1(), public_key)?;

    let response_data = construct_der(|writer| writer.write_sequence(|writer| {
        // responderID byKey
        writer.next().write_tagged(Tag::context(2), |writer| writer.write_bytes(&key_hash));
        write_time(writer.next(), now);
        writer.next().write_sequence(|writer| {
            for (cert_id, status) in request.cert_ids.iter().zip(&statuses) {
                writer.next().write_sequence(|writer| {
                    writer.next().write_der(&cert_id.der);
                    write_status(writer.next(), status, now);
                    write_time(writer.next(), now);
                    writer.next().write_tagged(Tag::context(0), |writer| write_time(writer, next_update));
                });
            }
        });
        if let Some(nonce) = &request.nonce {
            writer.next().write_tagged(Tag::context(1), |writer| writer.write_sequence(|writer| {
                writer.next().write_sequence(|writer| {
                    write_oid(writer.next(), OID_OCSP_NONCE);
                    writer.next().write_bytes(&construct_der(|writer| writer.write_bytes(nonce)));
                });
            }));
        }
    }));

    let (digest, signature_algorithm) = signature_algorithm(key)?;
    let mut signer = match digest {
        Some(digest) => Signer::new(digest, key)?,
        None => Signer::new_without_digest(key)?,
    };
    let signature = signer.sign_oneshot_to_vec(&response_data)?;

    let basic_response = construct_der(|writer| writer.write_sequence(|writer| {
        writer.next().write_der(&response_data);
        writer.next().write_der(&signature_algorithm);
        writer.next().write_bitvec_bytes(&signature, signature.len() * 8);
    }));
    Ok(construct_der(|writer| writer.write_sequence(|writer| {
        // successful
        writer.next().write_enum(0);
        writer.next().write_tagged(Tag::context(0), |writer| writer.write_sequence(|writer| {
            write_oid(writer.next(), OID_OCSP_BASIC);
            writer.next().write_bytes(&basic_response);
        }));
    })))
}

/// Returns the digest and the DER encoded AlgorithmIdentifier for signatures with the given key.
fn signature_algorithm(key: &PKey<Private>) -> Result<(Option<MessageDigest>, Vec<u8>)> {
    let (digest, oid, null_parameters): (_, &[u64], _) = match key.id() {
        Id::RSA => (Some(MessageDigest::sha256()), &[1, 2, 840, 113549, 1, 1, 11], true),
        Id::EC => match key.ec_key()?.group().degree() {
            ..=256 => (Some(MessageDigest::sha256()), &[1, 2, 840, 10045, 4, 3, 2], false),
            257..=384 => (Some(MessageDigest::sha384()), &[1, 2, 840, 10045, 4, 3, 3], false),
            _ => (Some(MessageDigest::sha512()), &[1, 2, 840, 10045, 4, 3, 4], false),
        },
        Id::ED25519 => (None, &[1, 3, 101, 112], false),
        id => bail!("Unsupported CA key type {}", id.as_raw()),
    };
    let algorithm = construct_der(|writer| writer.write_sequence(|writer| {
        write_oid(writer.next(), oid);
        if null_parameters {
            writer.next().write_null();
        }
    }));
    Ok((digest, algorithm))
}

fn write_oid(writer: DERWriter, oid: &[u64]) {
    writer.write_oid(&ObjectIdentifier::from_slice(oid));
}

fn write_time(writer: DERWriter, time: OffsetDateTime) {
    writer.write_generalized_time(&GeneralizedTime::from_datetime(time));
}

fn write_status(writer: DERWriter, status: &CertStatus, now: OffsetDateTime) {
    match status {
        CertStatus::Good => writer.write_tagged_implicit(Tag::context(0), |writer| writer.write_null()),
        CertStatus::Revoked(revoked_at) => writer.write_tagged_implicit(Tag::context(1), |writer| {
            // The time of an imported revocation can be anything, so fall back like the CRL does
            let revoked_at = OffsetDateTime::from_unix_timestamp(*revoked_at).ok()
                .filter(|time| (0..10000).contains(&time.year()))
                .unwrap_or(now);
            writer.write_sequence(|writer| write_time(writer.next(), revoked_at));
        }),
        CertStatus::Unknown => writer.write_tagged_implicit(Tag::context(2), |writer| writer.write_null()),
    }
}

impl CertId {
    fn names_issuer(&self, subject: &[u8], public_key: &[u8]) -> Result<bool> {
        let digest = if self.hash_algorithm == oid_content(OID_SHA1) {
            MessageDigest::sha1()
        } else if self.hash_algorithm == oid_content(OID_SHA256) {
            MessageDigest::sha256()
        } else {
            return Ok(false);
        };
        Ok(*hash(digest, subject)? == *self.issuer_name_hash && *hash(digest, public_key)? == *self.issuer_key_hash)
    }
}

/// The content octets of an OID, without tag and length.
fn oid_content(oid: &[u64]) -> Vec<u8> {
    construct_der(|writer| write_oid(writer, oid)).split_off(2)
}

/// Reads a series of DER elements. Requests are untrusted, so they are only parsed with `asn1_rs`, which
/// checks every length. yasna is only used for writing: skipping an element there can overflow and panic.
struct DerReader<'a>(&'a [u8]);

impl<'a> DerReader<'a> {
    fn optional(&mut self, identifier: u8) -> Result<Option<&'a [u8]>> {
        if self.0.first() != Some(&identifier) {
            return Ok(None);
        }
        let (rest, element) = Any::from_der(self.0).map_err(|e| anyhow!("Invalid DER: {e}"))?;
        self.0 = rest;
        Ok(Some(element.data))
    }

    fn required(&mut self, identifier: u8) -> Result<&'a [u8]> {
        self.optional(identifier)?.ok_or_else(|| anyhow!("Element {identifier:#04x} is missing"))
    }

    fn end(self) -> Result<()> {
        ensure!(self.0.is_empty(), "Unexpected data");
        Ok(())
    }
}

/// Parses an OCSPRequest. The optional signature of the client is not checked, as everyone may ask.
fn parse_request(der: &[u8]) -> Result<OcspRequest> {
    let mut outer = DerReader(der);
    let mut request = DerReader(outer.required(SEQUENCE)?);
    outer.end()?;
    let mut tbs_request = DerReader(request.required(SEQUENCE)?);
    request.optional(CONTEXT_0)?;
    request.end()?;

    if let Some(version) = tbs_request.optional(CONTEXT_0)? {
        let mut version = DerReader(version);
        ensure!(version.required(INTEGER)? == [0], "Unsupported version");
        version.end()?;
    }
    // requestorName
    tbs_request.optional(CONTEXT_1)?;
    let mut request_list = DerReader(tbs_request.required(SEQUENCE)?);
    let extensions = tbs_request.optional(CONTEXT_2)?;
    tbs_request.end()?;

    let mut cert_ids = Vec::new();
    while !request_list.0.is_empty() {
        let mut single_request = DerReader(request_list.required(SEQUENCE)?);
        cert_ids.push(parse_cert_id(&mut single_request)?);
        if let Some(extensions) = single_request.optional(CONTEXT_0)? {
            parse_extensions(extensions)?;
        }
        single_request.end()?;
    }
    ensure!(!cert_ids.is_empty(), "No certificate requested");

    let nonce = extensions.map(parse_extensions).transpose()?.flatten();
    Ok(OcspRequest { cert_ids, nonce })
}

fn parse_cert_id(reader: &mut DerReader) -> Result<CertId> {
    let start = reader.0;
    let mut cert_id = DerReader(reader.required(SEQUENCE)?);
    let der = start[..start.len() - reader.0.len()].to_vec();

    // The parameters of the hash algorithm are either NULL or absent, and carry no information
    let hash_algorithm = DerReader(cert_id.required(SEQUENCE)?).required(OID)?.to_vec();
    let issuer_name_hash = cert_id.required(OCTET_STRING)?.to_vec();
    let issuer_key_hash = cert_id.required(OCTET_STRING)?.to_vec();
    let serial = cert_id.required(INTEGER)?;
    ensure!(!serial.is_empty(), "Empty serial number");
    let serial = serial.iter().copied().skip_while(|byte| *byte == 0).collect();
    cert_id.end()?;

    Ok(CertId { der, hash_algorithm, issuer_name_hash, issuer_key_hash, serial })
}

/// Returns the nonce, if there is one.
fn parse_extensions(der: &[u8]) -> Result<Option<Vec<u8>>> {
    let mut outer = DerReader(der);
    let mut extensions = DerReader(outer.required(SEQUENCE)?);
    outer.end()?;

    let mut nonce = None;
    while !extensions.0.is_empty() {
        let mut extension = DerReader(extensions.required(SEQUENCE)?);
        let oid = extension.required(OID)?;
        let critical = extension.optional(BOOLEAN)?.is_some_and(|value| value != [0]);
        let value = extension.required(OCTET_STRING)?;
        extension.end()?;

        if oid == oid_content(OID_OCSP_NONCE) {
            ensure!(nonce.is_none(), "More than one nonce");
            let mut value = DerReader(value);
            let octets = value.required(OCTET_STRING)?;
            value.end()?;
            ensure!(NONCE_LENGTHS.contains(&octets.len()), "Invalid nonce length");
            nonce = Some(octets.to_vec());
        } else {
            ensure!(!critical, "Unsupported critical extension");
        }
    }
    Ok(nonce)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(serial: &[u8], nonce: Option<&[u8]>) -> Vec<u8> {
        construct_der(|writer| writer.write_sequence(|writer| {
            writer.next().write_sequence(|writer| {
                writer.next().write_sequence(|writer| writer.next().write_sequence(|writer| {
                    writer.next().write_sequence(|writer| {
                        writer.next().write_sequence(|writer| {
                            write_oid(writer.next(), OID_SHA1);
                            writer.next().write_null();
                        });
                        writer.next().write_bytes(&[1; 20]);
                        writer.next().write_bytes(&[2; 20]);
                        writer.next().write_tagged_implicit(Tag { tag_class: yasna::TagClass::Universal, tag_number: 2 }, |writer| writer.write_bytes(serial));
                    });
                }));
                if let Some(nonce) = nonce {
                    writer.next().write_tagged(Tag::context(2), |writer| writer.write_sequence(|writer| {
                        writer.next().write_sequence(|writer| {
                            write_oid(writer.next(), OID_OCSP_NONCE);
                            writer.next().write_bytes(&construct_der(|writer| writer.write_bytes(nonce)));
                        });
                    }));
                }
            });
        }))
    }

    #[test]
    fn parses_serial_without_leading_zeros() {
        for (encoded, expected) in [(&[0x00, 0x80, 0x01][..], &[0x80, 0x01][..]), (&[0x12, 0x00], &[0x12, 0x00]), (&[0x00], &[])] {
            let request = parse_request(&request(encoded, None)).unwrap();
            assert_eq!(request.cert_ids[0].serial, expected);
            assert!(request.nonce.is_none());
        }
        assert!(parse_request(&request(&[], None)).is_err());
    }

    #[test]
    fn checks_nonce_length() {
        for length in [1, 16, 32, 128] {
            assert_eq!(parse_request(&request(&[1], Some(&vec![7; length]))).unwrap().nonce, Some(vec![7; length]));
        }
        for length in [0, 129] {
            assert!(parse_request(&request(&[1], Some(&vec![7; length]))).is_err());
        }
    }

    #[test]
    fn rejects_hostile_input_without_panic() {
        let valid = request(&[0x00, 0xff], Some(&[7; 32]));
        for length in 0..valid.len() {
            assert!(parse_request(&valid[..length]).is_err());
        }
        for position in 0..valid.len() {
            for byte in 0..=u8::MAX {
                let mut changed = valid.clone();
                changed[position] = byte;
                let _ = parse_request(&changed);
            }
        }
        // Lengths that would overflow, indefinite length and trailing data
        assert!(parse_request(&[0x30, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]).is_err());
        assert!(parse_request(&[0x30, 0x80, 0x00, 0x00]).is_err());
        assert!(parse_request(&[&valid[..], &[0]].concat()).is_err());
        assert!(parse_request(&[0x30; MAX_REQUEST_SIZE]).is_err());
        // No certificate requested
        assert!(parse_request(&[0x30, 0x04, 0x30, 0x02, 0x30, 0x00]).is_err());
    }
}
