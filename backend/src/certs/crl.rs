use std::borrow::Cow;
#[cfg(feature = "test-mode")]
use std::env::temp_dir;
use std::fs;
use anyhow::anyhow;
use rcgen::{CertificateRevocationListParams, Issuer, KeyIdMethod, KeyPair, RevocationReason, RevokedCertParams, SerialNumber};
use time::{Duration, OffsetDateTime};
use tokio::sync::Mutex;
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::ParsedExtension;
use x509_parser::pem::parse_x509_pem;
use x509_parser::prelude::{CertificateRevocationList, FromDer};
use crate::certs::common::CA;
use crate::data::enums::{CAType, DataFormat};
use crate::data::error::ApiError;
use crate::db::VaulTLSDB;
use crate::settings::Settings;

/// Held while a CRL/KRL is built and saved and the CRL number is bumped. Without it, concurrent publishes for
/// the same CA could overwrite each other's list with one that misses a revocation, or reuse a CRL number.
pub(crate) static CRL_PUBLISH_LOCK: Mutex<()> = Mutex::const_new(());

pub(crate) async fn create_new_crl(db: &VaulTLSDB, settings: &Settings, ca: &mut CA) -> Result<Vec<u8>, ApiError> {
    let _guard = CRL_PUBLISH_LOCK.lock().await;
    publish_new_crl(db, settings, ca).await
}

/// Must be called with `CRL_PUBLISH_LOCK` held, and with `ca` read after taking it so its CRL number is current.
pub(crate) async fn publish_new_crl(db: &VaulTLSDB, settings: &Settings, ca: &mut CA) -> Result<Vec<u8>, ApiError> {
    let (revoked_params, crl_next_update_hours) = create_crl_params(db, settings, ca).await?;
    let crl_der = create_crl(ca, revoked_params, crl_next_update_hours)?;
    save_crl(crl_der.clone(), ca.id)?;
    db.increase_ca_crl_number(ca.id, ca.crl_number).await?;
    Ok(crl_der)
}

pub(crate) async fn create_crl_params(db: &VaulTLSDB, settings: &Settings, ca: &CA) -> Result<(Vec<(Vec<u8>, i64)>, i64), ApiError>{
    assert_eq!(ca.ca_type, CAType::TLS);

    let revoked_params = db.get_revocations(ca.id).await?;

    let crl_next_update_hours = settings.get_crl_next_update_hours();

    Ok((revoked_params, crl_next_update_hours))
}

pub(crate) fn ca_serial(ca: &CA) -> Result<Vec<u8>, ApiError> {
    let (_, cert) = X509Certificate::from_der(&ca.cert)
        .map_err(|e| ApiError::Other(format!("Could not parse CA certificate {}: {e}", ca.id)))?;
    Ok(cert.tbs_certificate.serial.to_bytes_be())
}

#[cfg(not(feature = "test-mode"))]
pub(crate) fn retrieve_crl(ca_id: i64) -> anyhow::Result<Vec<u8>> {
    let ca_id_file_path = crate::constants::CRL_FILE_PATTERN.replace("{}", &ca_id.to_string());
    Ok(fs::read(ca_id_file_path)?)
}

#[cfg(feature = "test-mode")]
fn test_crl_path(ca_id: i64) -> anyhow::Result<std::path::PathBuf> {
    let mut path = temp_dir();
    path.push(format!("vaultls-test-{}-{:?}", std::process::id(), std::thread::current().id()));
    fs::create_dir_all(&path)?;
    path.push(format!("crl-{}.crl", ca_id));
    Ok(path)
}

#[cfg(feature = "test-mode")]
pub(crate) fn retrieve_crl(ca_id: i64) -> anyhow::Result<Vec<u8>> {
    Ok(fs::read(test_crl_path(ca_id)?)?)
}

pub(crate) fn create_and_save_crl(ca: &mut CA, revoked_certs: Vec<(Vec<u8>, i64)>, crl_next_update_hours: i64) -> anyhow::Result<()> {
    let crl_der = create_crl(ca, revoked_certs, crl_next_update_hours)?;
    save_crl(crl_der, ca.id)
}

fn extract_ski(cert: &X509Certificate) -> anyhow::Result<Vec<u8>> {
    cert.extensions()
        .iter()
        .find_map(|ext| match ext.parsed_extension() {
            ParsedExtension::SubjectKeyIdentifier(ski) => Some(ski.0.to_vec()),
            _ => None,
        })
        .ok_or_else(|| anyhow!("No SKI extension found"))
}

pub fn create_crl(ca: &mut CA, revoked_certs: Vec<(Vec<u8>, i64)>, crl_next_update_hours: i64) -> anyhow::Result<Vec<u8>> {
    if ca.revoked_at.is_some() {
        return Err(anyhow!("CA {} is revoked; its CRL is frozen", ca.id));
    }
    let ca_key_pair = KeyPair::try_from(ca.key.clone())?;
    let issuer = Issuer::from_ca_cert_der(&ca.cert.clone().into(), ca_key_pair)?;

    let now = OffsetDateTime::now_utc();
    let next_update = now + Duration::hours(crl_next_update_hours);
    ca.crl_number += 1;
    let crl_number = ca.crl_number;

    let (_, cert) = X509Certificate::from_der(&ca.cert)
        .map_err(|e| anyhow!("Failed to parse certificate for SKI: {}", e))?;
    let ski = extract_ski(&cert)?;

    let revoked_params = revoked_certs.into_iter().map(|(serial, revoked_at)| {
        RevokedCertParams {
            serial_number: SerialNumber::from(serial),
            revocation_time: OffsetDateTime::from_unix_timestamp(revoked_at).unwrap_or(now),
            reason_code: Some(RevocationReason::Unspecified),
            invalidity_date: None,
        }
    }).collect();

    let crl_params = CertificateRevocationListParams {
        this_update: now,
        next_update,
        crl_number: SerialNumber::from(crl_number.unsigned_abs()),
        issuing_distribution_point: None,
        revoked_certs: revoked_params,
        key_identifier_method: KeyIdMethod::PreSpecified(ski),
    };

    let crl = crl_params.signed_by(&issuer)?;
    Ok(crl.der().to_vec())
}

#[cfg(not(feature = "test-mode"))]
pub(crate) fn save_crl(crl_der: Vec<u8>, ca_id: i64) -> anyhow::Result<()> {
    let ca_id_file_path = crate::constants::CRL_FILE_PATTERN.replace("{}", &ca_id.to_string());
    fs::create_dir_all(crate::constants::CRL_DIR_PATH)?;
    fs::write(ca_id_file_path, crl_der).map_err(|e| crate::ApiError::Other(e.to_string()))?;
    Ok(())
}

#[cfg(feature = "test-mode")]
pub(crate) fn save_crl(crl_der: Vec<u8>, ca_id: i64) -> anyhow::Result<()> {
    fs::write(test_crl_path(ca_id)?, crl_der).map_err(|e| ApiError::Other(e.to_string()))?;
    Ok(())
}

pub fn extract_crl_number(crl_bytes: &[u8], format: DataFormat) -> anyhow::Result<i64> {
    let crl_der = match format {
        DataFormat::DER => Cow::Borrowed(crl_bytes),
        DataFormat::PEM => {
            let (_, pem) = parse_x509_pem(crl_bytes)
                .map_err(|e| anyhow!("Failed to parse CRL PEM: {e}"))?;
            Cow::Owned(pem.contents)
        }
    };

    let (_, crl) = CertificateRevocationList::from_der(&crl_der)
        .map_err(|e| anyhow!("Failed to parse CRL with x509-parser: {}", e))?;

    Ok(crl.extensions()
        .iter()
        .find_map(|ext| match ext.parsed_extension() {
            ParsedExtension::CRLNumber(num) => Some(num),
            _ => None,
        })
        .ok_or_else(|| anyhow!("No CRL number extension found in CRL"))?
        .to_string()
        .parse::<i64>()?)
}