use std::env;
use anyhow::{anyhow, bail, ensure, Result};
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use openssl::hash::{hash, MessageDigest};
use openssl::pkey::{Id, PKey, Private};
use openssl::sign::Signer;
use openssl::x509::X509;
use rocket::{get, post, routes, Responder, Route, State};
use rocket::data::{Data, ToByteUnit};
use rocket::http::Header;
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
/// Validators ask for one certificate. Each one costs a database query, so a request cannot ask for many.
const MAX_CERT_IDS: usize = 8;
const NEXT_UPDATE_HOURS: i64 = 1;
/// A validator whose clock is behind would otherwise see a response that is not valid yet
const THIS_UPDATE_BACKDATE_MINUTES: i64 = 5;
/// A cache must not keep a response until the moment it expires
const CACHE_MAX_AGE_SECONDS: i64 = NEXT_UPDATE_HOURS * 3600 - 60;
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
const NULL: u8 = 0x05;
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

/// Checks `VAULTLS_OCSP_URL` at startup. The URL is written into certificates, where a mistake stays until
/// they are renewed.
pub(crate) fn check_url() -> Result<()> {
    ocsp_url().map_or(Ok(()), |url| validate_url(&url))
}

fn validate_url(url: &str) -> Result<()> {
    let host = url.strip_prefix("http://").or_else(|| url.strip_prefix("https://")).unwrap_or_default();
    ensure!(!host.is_empty() && !host.starts_with('/'), "VAULTLS_OCSP_URL must start with http:// or https://, followed by a host");
    ensure!(url.bytes().all(|byte| byte.is_ascii_graphic()), "VAULTLS_OCSP_URL must only contain ASCII characters without spaces");
    ensure!(!url.contains(['?', '#']), "VAULTLS_OCSP_URL must not contain a query or fragment");
    Ok(())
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

#[derive(Responder)]
#[response(content_type = "application/ocsp-response")]
struct HttpResponse {
    der: Vec<u8>,
    cache_control: Header<'static>,
}

#[post("/<ca_id>", data = "<body>")]
async fn ocsp_post(state: &State<AppState>, ca_id: i64, body: Data<'_>) -> Option<HttpResponse> {
    if !is_enabled() {
        return None;
    }
    let request = match body.open(MAX_REQUEST_SIZE.bytes()).into_bytes().await {
        Ok(bytes) if bytes.is_complete() => bytes.into_inner(),
        _ => return Some(to_http(Err(OcspError::MalformedRequest), false)),
    };
    Some(to_http(respond(&state.db, ca_id, &request).await, false))
}

/// The request is taken from the raw path, as Rocket drops empty segments and base64 can contain `//`.
#[get("/<ca_id>/<_..>")]
async fn ocsp_get(state: &State<AppState>, ca_id: i64, uri: &Origin<'_>) -> Option<HttpResponse> {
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
    Some(to_http(response, true))
}

fn decode_get_request(encoded: &str) -> Result<Vec<u8>> {
    // Base64 needs 4 characters for 3 bytes, and percent-encoding up to 3 for each of them
    ensure!(encoded.len() <= MAX_REQUEST_SIZE * 4, "Request too large");
    let base64 = rocket::http::RawStr::new(encoded).percent_decode()?;
    let request = BASE64_STANDARD.decode(base64.as_bytes())?;
    ensure!(request.len() <= MAX_REQUEST_SIZE, "Request too large");
    Ok(request)
}

/// Only the answer to a GET request can be cached (RFC 5019, section 6), and only a signed one without a
/// nonce: an error may be gone with the next request, and a nonce is not asked for twice.
fn to_http(response: Result<SignedResponse, OcspError>, get: bool) -> HttpResponse {
    let cache_control = match &response {
        Ok(response) if get && !response.has_nonce => format!("public, max-age={CACHE_MAX_AGE_SECONDS}, no-transform, must-revalidate"),
        _ => "no-store".to_string(),
    };
    let der = response.map(|response| response.der).unwrap_or_else(|error| construct_der(|writer| {
        writer.write_sequence(|writer| writer.next().write_enum(error as i64))
    }));
    HttpResponse { der, cache_control: Header::new("Cache-Control", cache_control) }
}

struct SignedResponse {
    der: Vec<u8>,
    has_nonce: bool,
}

async fn respond(db: &VaulTLSDB, ca_id: i64, request: &[u8]) -> Result<SignedResponse, OcspError> {
    let request = parse_request(request).map_err(|e| {
        debug!(ca_id, "Malformed OCSP request: {e}");
        OcspError::MalformedRequest
    })?;

    let ca = db.get_ca_by_id(ca_id).await.map_err(|e| ca_error(ca_id, &e))?;
    if ca.ca_type != CAType::TLS || ca.revoked_at.is_some() {
        return Err(OcspError::Unauthorized);
    }
    let internal_error = move |e: anyhow::Error| {
        warn!(ca_id, "Could not create OCSP response: {e}");
        OcspError::InternalError
    };
    let statuses = cert_statuses(db, &ca, &request).await.map_err(internal_error)?;

    // Loading the key and signing take milliseconds with RSA, which would block the async worker
    let has_nonce = request.nonce.is_some();
    let der = tokio::task::spawn_blocking(move || {
        let key = signing_key(&ca).map_err(|e| {
            warn!(ca_id, "CA cannot sign OCSP responses: {e}");
            OcspError::Unauthorized
        })?;
        sign_response(&ca, &key, &request, &statuses).map_err(internal_error)
    }).await.map_err(|e| internal_error(e.into()))??;
    Ok(SignedResponse { der, has_nonce })
}

/// Only a CA that does not exist is `unauthorized`. If the database fails, the client should ask again.
fn ca_error(ca_id: i64, error: &anyhow::Error) -> OcspError {
    if matches!(error.downcast_ref(), Some(rusqlite::Error::QueryReturnedNoRows)) {
        return OcspError::Unauthorized;
    }
    warn!(ca_id, "Could not load CA for OCSP response: {error}");
    OcspError::InternalError
}

fn signing_key(ca: &CA) -> Result<PKey<Private>> {
    let key = PKey::private_key_from_der(&ca.key)?;
    ensure!(X509::from_der(&ca.cert)?.public_key()?.public_eq(&key), "The key does not match the certificate");
    Ok(key)
}

async fn cert_statuses(db: &VaulTLSDB, ca: &CA, request: &OcspRequest) -> Result<Vec<CertStatus>> {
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
    Ok(statuses)
}

fn sign_response(ca: &CA, key: &PKey<Private>, request: &OcspRequest, statuses: &[CertStatus]) -> Result<Vec<u8>> {
    let (_, cert) = X509Certificate::from_der(&ca.cert)?;
    let public_key = &cert.public_key().subject_public_key.data;

    // Whole seconds, as RFC 5280 does not allow fractions in GeneralizedTime
    let now = OffsetDateTime::now_utc().replace_nanosecond(0)?;
    let this_update = now - Duration::minutes(THIS_UPDATE_BACKDATE_MINUTES);
    let next_update = now + Duration::hours(NEXT_UPDATE_HOURS);
    let key_hash = hash(MessageDigest::sha1(), public_key)?;

    let response_data = construct_der(|writer| writer.write_sequence(|writer| {
        // responderID byKey
        writer.next().write_tagged(Tag::context(2), |writer| writer.write_bytes(&key_hash));
        write_time(writer.next(), now);
        writer.next().write_sequence(|writer| {
            for (cert_id, status) in request.cert_ids.iter().zip(statuses) {
                writer.next().write_sequence(|writer| {
                    writer.next().write_der(&cert_id.der);
                    write_status(writer.next(), status, now);
                    write_time(writer.next(), this_update);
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
        ensure!(cert_ids.len() < MAX_CERT_IDS, "More than {MAX_CERT_IDS} certificates requested");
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

    // The parameters of the hash algorithm are either NULL or absent, and carry no information.
    // Nothing else is accepted, as the CertID is repeated in the signed response.
    let mut algorithm = DerReader(cert_id.required(SEQUENCE)?);
    let hash_algorithm = algorithm.required(OID)?.to_vec();
    ensure!(algorithm.optional(NULL)?.is_none_or(|null| null.is_empty()), "Invalid NULL");
    algorithm.end()?;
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
        build_request(1, &[NULL, 0], serial, nonce)
    }

    /// `hash_parameters` is the DER that follows the OID of the hash algorithm.
    fn build_request(cert_ids: usize, hash_parameters: &[u8], serial: &[u8], nonce: Option<&[u8]>) -> Vec<u8> {
        let hash_algorithm = [&[SEQUENCE, 7 + hash_parameters.len() as u8, OID, 5][..], &oid_content(OID_SHA1), hash_parameters].concat();
        construct_der(|writer| writer.write_sequence(|writer| {
            writer.next().write_sequence(|writer| {
                writer.next().write_sequence(|writer| for _ in 0..cert_ids {
                    writer.next().write_sequence(|writer| writer.next().write_sequence(|writer| {
                        writer.next().write_der(&hash_algorithm);
                        writer.next().write_bytes(&[1; 20]);
                        writer.next().write_bytes(&[2; 20]);
                        writer.next().write_tagged_implicit(Tag { tag_class: yasna::TagClass::Universal, tag_number: 2 }, |writer| writer.write_bytes(serial));
                    }));
                });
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
    fn limits_certificates_per_request() {
        assert_eq!(parse_request(&build_request(MAX_CERT_IDS, &[NULL, 0], &[1], None)).unwrap().cert_ids.len(), MAX_CERT_IDS);
        assert!(parse_request(&build_request(MAX_CERT_IDS + 1, &[NULL, 0], &[1], None)).is_err());
    }

    #[test]
    fn checks_hash_parameters() {
        for parameters in [&[][..], &[NULL, 0]] {
            let request = parse_request(&build_request(1, parameters, &[1], None)).unwrap();
            assert_eq!(request.cert_ids[0].hash_algorithm, oid_content(OID_SHA1));
        }
        for parameters in [&[NULL, 1, 0][..], &[OCTET_STRING, 1, 7], &[NULL, 0, NULL, 0], &[SEQUENCE, 0], &[NULL]] {
            assert!(parse_request(&build_request(1, parameters, &[1], None)).is_err(), "{parameters:?}");
        }
    }

    #[test]
    fn validates_url() {
        for url in ["http://pki.example.com", "https://pki.example.com:2277/pki", "http://[::1]:2277", "http://192.168.1.1"] {
            validate_url(url).unwrap();
        }
        for url in ["pki.example.com", "ftp://pki.example.com", "http:", "http://", "http:///ocsp", "http://pki.example.com/ ocsp",
            "http://pki.example.com\n", "http://pk\u{ed}.example.com", "http://pki.example.com/?a=b", "http://pki.example.com/#a"] {
            assert!(validate_url(url).is_err(), "{url}");
        }
    }

    #[test]
    fn only_a_missing_ca_is_unauthorized() {
        let missing = anyhow::Error::new(rusqlite::Error::QueryReturnedNoRows).context("No CA found");
        assert_eq!(ca_error(1, &missing), OcspError::Unauthorized);
        for error in [anyhow!("DB pool error: timed out"), anyhow::Error::new(rusqlite::Error::InvalidQuery)] {
            assert_eq!(ca_error(1, &error), OcspError::InternalError);
        }
    }

    /// The database can hold any number, e.g. from a CRL that was imported with another version
    #[test]
    fn writes_any_revocation_time() {
        let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        let revoked = |time: OffsetDateTime| construct_der(|writer| {
            writer.write_tagged_implicit(Tag::context(1), |writer| writer.write_sequence(|writer| write_time(writer.next(), time)))
        });
        // Year 0, 1949, 1970, 2050 and 9999 can be written, anything else becomes the time of the response
        for (revoked_at, expected) in [
            (-62_167_219_200, None), (-631_152_001, None), (-1, None), (0, None), (2_524_608_000, None), (253_402_300_799, None),
            (i64::MIN, Some(now)), (-62_167_219_201, Some(now)), (253_402_300_800, Some(now)), (i64::MAX, Some(now)),
        ] {
            let expected = expected.unwrap_or_else(|| OffsetDateTime::from_unix_timestamp(revoked_at).unwrap());
            let status = construct_der(|writer| write_status(writer, &CertStatus::Revoked(revoked_at), now));
            assert_eq!(status, revoked(expected), "{revoked_at}");
            // GeneralizedTime with four digits for the year and without fraction
            assert_eq!(status[..4], [CONTEXT_1, 17, 0x18, 15], "{revoked_at}");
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
