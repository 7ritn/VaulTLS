use std::fs;
use tracing::{info, warn};
use crate::constants::{CA_DIR_PATH, CA_FILE_PATTERN, CA_TLS_FILE_PATH};
use anyhow::Result;
use crate::certs::common::CA;
#[cfg(not(feature = "test-mode"))]
use crate::certs::crl::create_new_crl;
use crate::certs::crl::{parse_imported_crl, retrieve_crl, save_crl};
use crate::data::enums::CAType;
use crate::db::VaulTLSDB;
use crate::settings::Settings;
#[cfg(not(feature = "test-mode"))]
use crate::constants::CRL_FILE_PATTERN;

/// Migrates the Certificate Authority (CA) storage to a separate directory.
pub(crate) fn migrate_ca_storage() -> Result<()> {
    if fs::exists("./ca.cert").is_ok_and(|exists| exists) {
        info!("Migrating CA storage to separate directory");
        fs::create_dir(CA_DIR_PATH)?;
        fs::rename("./ca.cert", CA_TLS_FILE_PATH)?;
        fs::copy(CA_TLS_FILE_PATH, CA_FILE_PATTERN.replace("{}", "1"))?;
    }
    Ok(())
}

#[cfg(not(feature = "test-mode"))]
pub(crate) async fn migrate_create_all_new_crl(ca_id_list: Vec<CA>, db: &VaulTLSDB, settings: &Settings) -> Result<()> {
    info!("Checking for missing CRLs CA");
    for mut ca in ca_id_list {
        let ca_path = CRL_FILE_PATTERN.replace("{}", &ca.id.to_string());
        if !fs::exists(ca_path).is_ok_and(|exists| exists) {
            info!("Creating empty CRL for CA {} (ID {})", ca.name, ca.id);
            let _ = create_new_crl(db, settings, &mut ca).await;
        }
    }
    Ok(())
}

#[cfg(feature = "test-mode")]
pub(crate) async fn migrate_create_all_new_crl(_ca_id_list: Vec<CA>, _db: &VaulTLSDB, _settings: &Settings) -> Result<()> {
    Ok(())
}

/// Imported CRLs used to be stored as uploaded without copying their entries into the revocations table,
/// so re-signing the CRL would drop them. Idempotent, so it runs on every startup.
pub(crate) async fn migrate_imported_crl_revocations(db: &VaulTLSDB) -> Result<()> {
    for ca in db.get_all_ca().await?.into_iter().filter(|ca| ca.ca_type == CAType::TLS) {
        let Ok(crl_bytes) = retrieve_crl(ca.id) else { continue };
        let crl = match parse_imported_crl(&crl_bytes, &ca.cert) {
            Ok(crl) => crl,
            Err(e) => {
                warn!(ca_id = ca.id, "Could not read stored CRL: {e}");
                continue;
            }
        };
        let inserted = db.insert_crl_revocations(ca.id, crl.revocations).await?;
        if inserted > 0 {
            info!(ca_id = ca.id, inserted, "Copied revocations from stored CRL");
        }
        // Imported PEM CRLs were stored as PEM, but the file is served as DER
        if crl.der != crl_bytes {
            save_crl(crl.der, ca.id)?;
        }
    }
    Ok(())
}
