#[cfg(feature = "test-mode")]
use std::env::temp_dir;
use std::fs;
use std::time::Duration as StdDuration;
use anyhow::anyhow;
use rcgen::{CertificateRevocationListParams, Issuer, KeyIdMethod, KeyPair, RevocationReason, RevokedCertParams, SerialNumber};
use time::{Duration, OffsetDateTime};
use tokio::sync::Mutex;
use tokio::time::sleep;
use tracing::{info, warn};
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::ParsedExtension;
use x509_parser::pem::parse_x509_pem;
use x509_parser::prelude::{CertificateRevocationList, FromDer};
use crate::certs::common::CA;
use crate::data::enums::CAType;
use crate::data::error::ApiError;
use crate::db::VaulTLSDB;
use crate::settings::Settings;

/// Held while a CRL/KRL is built and saved and the CRL number is bumped. Without it, concurrent publishes for
/// the same CA could overwrite each other's list with one that misses a revocation, or reuse a CRL number.
pub(crate) static CRL_PUBLISH_LOCK: Mutex<()> = Mutex::const_new(());

const MAX_CRL_RENEWAL_CHECK_INTERVAL: StdDuration = StdDuration::from_secs(60 * 60);

/// A CRL is renewed once less than half of the configured validity remains, so validators that cache
/// it until nextUpdate always get a fresh one in time.
pub(crate) fn crl_needs_renewal(crl_der: &[u8], crl_next_update_hours: i64) -> bool {
    let Ok((_, crl)) = CertificateRevocationList::from_der(crl_der) else { return true };
    let Some(next_update) = crl.next_update() else { return true };
    let remaining_secs = next_update.timestamp() - OffsetDateTime::now_utc().unix_timestamp();
    remaining_secs < crl_next_update_hours * 60 * 60 / 2
}

/// Must be called with `CRL_PUBLISH_LOCK` held. Fetches the CA itself so the CRL number is current.
pub(crate) async fn renew_crl_if_needed(db: &VaulTLSDB, settings: &Settings, ca_id: i64) -> Result<Option<Vec<u8>>, ApiError> {
    let mut ca = db.get_ca_by_id(ca_id).await.map_err(|_| ApiError::NotFound(None))?;
    if ca.ca_type != CAType::TLS || ca.revoked_at.is_some() {
        return Ok(None);
    }
    if let Ok(crl_der) = retrieve_crl(ca_id) && !crl_needs_renewal(&crl_der, settings.get_crl_next_update_hours()) {
        return Ok(None);
    }
    info!(ca_id, "Renewing CRL");
    Ok(Some(publish_new_crl(db, settings, &mut ca).await?))
}

pub(crate) async fn renew_all_crls(db: &VaulTLSDB, settings: &Settings) {
    let cas = match db.get_all_ca().await {
        Ok(cas) => cas,
        Err(e) => {
            warn!("Could not load CAs for CRL renewal: {e}");
            return;
        }
    };
    for ca in cas.into_iter().filter(|ca| ca.ca_type == CAType::TLS && ca.revoked_at.is_none()) {
        let _guard = CRL_PUBLISH_LOCK.lock().await;
        if let Err(e) = renew_crl_if_needed(db, settings, ca.id).await {
            warn!(ca_id = ca.id, "Could not renew CRL: {e}");
        }
    }
}

pub(crate) async fn watch_crls(db: VaulTLSDB, settings: Settings) {
    info!("Starting CRL renewal watcher.");
    // Startup already ran a renewal, so wait before the first check
    loop {
        sleep(crl_renewal_check_interval(settings.get_crl_next_update_hours())).await;
        renew_all_crls(&db, &settings).await;
    }
}

/// A CRL is renewed at the first check after half its validity has passed, so with a check every quarter
/// of the validity, at least a quarter of it remains when the renewed CRL replaces the old one.
fn crl_renewal_check_interval(crl_next_update_hours: i64) -> StdDuration {
    StdDuration::from_secs(crl_next_update_hours.unsigned_abs() * 60 * 60 / 4).min(MAX_CRL_RENEWAL_CHECK_INTERVAL)
}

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

/// Moves the CRL file aside to `<file>.bak`, so a fresh CRL can be signed without losing the old file.
#[cfg(not(feature = "test-mode"))]
pub(crate) fn back_up_crl(ca_id: i64) -> anyhow::Result<String> {
    let ca_id_file_path = crate::constants::CRL_FILE_PATTERN.replace("{}", &ca_id.to_string());
    let backup_path = format!("{ca_id_file_path}.bak");
    fs::rename(ca_id_file_path, &backup_path)?;
    Ok(backup_path)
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

#[cfg(feature = "test-mode")]
pub(crate) fn back_up_crl(ca_id: i64) -> anyhow::Result<String> {
    let path = test_crl_path(ca_id)?;
    let backup_path = path.with_extension("crl.bak");
    fs::rename(path, &backup_path)?;
    Ok(backup_path.display().to_string())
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

pub(crate) struct ImportedCrl {
    pub(crate) der: Vec<u8>,
    pub(crate) crl_number: i64,
    pub(crate) revocations: Vec<(Vec<u8>, i64)>,
}

/// Renewals rebuild the CRL from the revocations table, so the entries of an imported CRL must be copied
/// there. It is rejected unless `ca_cert_der` signed it, as its entries become the CA's revocations.
pub(crate) fn parse_imported_crl(crl_bytes: &[u8], ca_cert_der: &[u8]) -> anyhow::Result<ImportedCrl> {
    let der = crl_to_der(crl_bytes)?;

    let ca_cert = openssl::x509::X509::from_der(ca_cert_der)?;
    let ca_public_key = ca_cert.public_key()?;
    let openssl_crl = openssl::x509::X509Crl::from_der(&der).map_err(|e| anyhow!("Failed to parse CRL: {e}"))?;
    if openssl_crl.issuer_name().to_der()? != ca_cert.subject_name().to_der()?
        || !openssl_crl.verify(&ca_public_key)?
    {
        return Err(anyhow!("CRL was not issued by this CA"));
    }

    parse_crl_entries(der)
}

/// Unlike `parse_imported_crl`, the issuer is not checked: the file was already served as the CA's CRL, and
/// copying its entries can only revoke more, while rejecting it would let the next renewal drop them.
pub(crate) fn parse_stored_crl(crl_bytes: &[u8]) -> anyhow::Result<ImportedCrl> {
    parse_crl_entries(crl_to_der(crl_bytes)?)
}

fn crl_to_der(crl_bytes: &[u8]) -> anyhow::Result<Vec<u8>> {
    if crl_bytes.trim_ascii_start().starts_with(b"-----BEGIN") {
        let (_, pem) = parse_x509_pem(crl_bytes).map_err(|e| anyhow!("Failed to parse CRL PEM: {e}"))?;
        Ok(pem.contents)
    } else {
        Ok(crl_bytes.to_vec())
    }
}

fn parse_crl_entries(der: Vec<u8>) -> anyhow::Result<ImportedCrl> {
    let (_, crl) = CertificateRevocationList::from_der(&der)
        .map_err(|e| anyhow!("Failed to parse CRL: {e}"))?;
    let crl_number = crl.crl_number()
        .and_then(|number| i64::try_from(number).ok())
        .unwrap_or(0);
    let revocations = crl.iter_revoked_certificates()
        .map(|revoked| (revoked.serial().to_bytes_be(), revoked.revocation_date.timestamp()))
        .collect();

    Ok(ImportedCrl { der, crl_number, revocations })
}
