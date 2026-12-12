use std::fs;
use tracing::{info, warn};
use crate::constants::{CA_DIR_PATH, CA_FILE_PATTERN, CA_TLS_FILE_PATH};
use anyhow::Result;
use crate::certs::crl::{parse_imported_crl, retrieve_crl, save_crl};
use crate::data::enums::CAType;
use crate::db::VaulTLSDB;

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
