use crate::constants::{DB_FILE_PATH, TEMP_DB_FILE_PATH};
use crate::data::api::ApiToken;
use crate::data::enums::{CAType, CertificateRenewMethod, UserRole};
use crate::data::objects::{Name, User};
use crate::helper::get_secret;
use anyhow::anyhow;
use anyhow::Result;
use include_dir::{include_dir, Dir};
use rusqlite::fallible_iterator::FallibleIterator;
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use rusqlite_migration::{HookError, HookResult, MigrationsBuilder, M};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use const_format::formatcp;
use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use tracing::{debug, error, info, trace, warn};
use crate::acme::types::{AcmeAccount, AcmeIdentifier, AdminAcmeOrder, AcmeOrderRow};
use crate::auth::password_auth::Password;
use crate::certs::common::{cert_data_from_raw, cert_data_serial, Certificate, CA};
use crate::certs::crl::{back_up_crl, parse_stored_crl, retrieve_crl, save_crl};

static MIGRATIONS_DIR: Dir = include_dir!("$CARGO_MANIFEST_DIR/migrations");
/// Migration that creates the revocations table, backfilled by [`backfill_revocations`].
const REVOCATIONS_MIGRATION: &str = "12-revocations";
const STORED_CRL_REVOCATIONS_MIGRATION: &str = "15-storedcrlrevocations";

/// `last_used_on` of an API token is written at most this often
const API_TOKEN_LAST_USED_INTERVAL_MS: i64 = 60 * 1000;

const CA_COLUMNS: &str = "id, name, created_on, valid_until, type, certificate, key, crl_number, parent_id, \
    (SELECT r.revoked_at FROM revocations r WHERE r.revoked_ca_id = ca_certificates.id), predecessor_id";
const USER_CERT_COLUMNS: &str = "uc.id, uc.name, uc.created_on, uc.valid_until, uc.data, uc.password, uc.user_id, uc.type, uc.renew_method, uc.ca_id, \
    (SELECT r.revoked_at FROM revocations r WHERE r.revoked_user_cert_id = uc.id), \
    uc.renewal_error";

macro_rules! db_do {
    ($pool:expr, $operation:expr) => {
        {
            let pool = $pool.clone();
            tokio::task::spawn_blocking(move || {
                let conn = pool.get().map_err(|e| {
                    anyhow!("DB pool error: {}", e)
                })?;
                $operation(&conn)
            }).await?
        }
    };
}


#[derive(Debug, Clone)]
pub(crate) struct VaulTLSDB {
    pool: Pool<SqliteConnectionManager>,
}

impl VaulTLSDB {
    pub(crate) fn new(db_encrypted: bool, mem: bool) -> Result<Self> {
        // The next two lines are for backward compatability and should be removed in a future release
        let db_initialized = if !mem {
            let db_path = Path::new(DB_FILE_PATH);
            db_path.exists()
        } else {
            false
        };

        let mut manager = if !mem {
            SqliteConnectionManager::file(DB_FILE_PATH)
        } else {
            debug!("Opening in-memory database");
            SqliteConnectionManager::memory()
        };

        let db_secret_result = get_secret("VAULTLS_DB_SECRET");
        manager = if db_encrypted {
            debug!("Using encrypted database");
            if let Some(ref db_secret_result) = db_secret_result {
                let db_secret = db_secret_result.clone();
                manager.with_init(move |conn| {
                    conn.pragma_update(None, "key", db_secret.clone())?;
                    conn.pragma_update(None, "foreign_keys", "ON")?;
                    Ok(())
                })
            } else {
                return Err(anyhow!("VAULTLS_DB_SECRET missing".to_string()));
            }
        } else {
            manager.with_init(|connection| {
                connection.pragma_update(None, "foreign_keys", "ON")?;
                Ok(())
            })
        };

        let pool = Pool::builder()
            .max_size(1)
            .build(manager)?;
        let mut connection = pool.get()?;

        // This if statement can be removed in a future version
        if db_initialized {
            debug!("Correcting user_version of database");
            let user_version: i32 = connection
                .pragma_query_value(None, "user_version", |row| row.get(0))
                .expect("Failed to get PRAGMA user_version");
            // Database already initialized, update user_version to 1
            if user_version == 0 {
                connection.pragma_update(None, "user_version", "1")?;
            }
        }

        Self::migrate_database(&mut connection)?;

        Ok(Self { pool })
    }

    pub(crate) fn migrate_to_encrypted(db_secret: &str) -> Result<()> {
        let connection = Connection::open(DB_FILE_PATH)?;
        connection.pragma_update(None, "foreign_keys", "ON")?;

        Self::create_encrypt_db(&connection, db_secret)?;
        drop(connection);
        Self::migrate_to_encrypted_db()?;
        info!("Migrated to encrypted database");
        Ok(())
    }

    /// Create a new encrypted database with cloned data
    fn create_encrypt_db(conn: &Connection, new_db_secret: &str) -> Result<()> {
        let encrypted_path = TEMP_DB_FILE_PATH;
        conn.execute(
            "ATTACH DATABASE ?1 AS encrypted KEY ?2",
            params![encrypted_path, new_db_secret],
        )?;

        // Migrate data
        conn.query_row("SELECT sqlcipher_export('encrypted');", [], |_row| Ok(()))?;
        // Copy user_version for migrations
        let user_version: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
        conn.pragma_update(Some("encrypted"), "user_version", user_version.to_string())?;

        conn.execute("DETACH DATABASE encrypted;", [])?;
        Ok(())
    }

    /// Migrate the unencrypted database to an encrypted database
    fn migrate_to_encrypted_db() -> Result<()> {
        fs::remove_file(DB_FILE_PATH)?;
        fs::rename(TEMP_DB_FILE_PATH, DB_FILE_PATH)?;
        Ok(())
    }

    fn migrate_database(conn: &mut Connection) -> Result<()> {
        let migration = |name: &str| {
            let up_sql = MIGRATIONS_DIR
                .get_file(format!("{name}/up.sql"))
                .and_then(|file| file.contents_utf8())
                .unwrap_or_else(|| panic!("Failed to load migration {name}"));
            let id: usize = name.split('-').next().and_then(|id| id.parse().ok())
                .unwrap_or_else(|| panic!("Invalid migration name {name}"));
            (id, up_sql)
        };
        let (revocations_id, revocations_sql) = migration(REVOCATIONS_MIGRATION);
        let (stored_crl_id, stored_crl_sql) = migration(STORED_CRL_REVOCATIONS_MIGRATION);
        let migrations = MigrationsBuilder::from_directory(&MIGRATIONS_DIR).expect("Failed to load migrations")
            .edit(revocations_id, move |_| M::up_with_hook(revocations_sql, backfill_revocations))
            .edit(stored_crl_id, move |_| M::up_with_hook(stored_crl_sql, copy_stored_crl_revocations))
            .finalize();
        migrations.to_latest(conn).expect("Failed to migrate database");
        debug!("Database migrated to latest version");

        Ok(())
    }

    pub(crate) async fn fix_password(&self) -> Result<()> {
        let users = self.get_all_user().await?;

        trace!("Checking for users with empty passwords");

        for id in users.iter().map(|user| user.id) {
            let user = self.get_user(id).await?;
            let Some(stored_password) = user.password_hash else { continue };
            if stored_password.is_outdated() {
                warn!("User {} ({}) has an outdated password hash and can not log in with it. Reset the password using VAULTLS_ACCOUNT_EMAIL and VAULTLS_ACCOUNT_PASSWORD.", user.name, user.email);
            } else if stored_password.verify("") {
                // Password stored is empty
                info!("Password for user {} is empty, disabling password", user.name);
                self.unset_user_password(user.id).await?;
            }
        }
        Ok(())
    }

    /// Insert a new CA certificate into the database
    /// Adds id to the Certificate struct
    pub(crate) async fn insert_ca(
        &self,
        mut ca: CA
    ) -> Result<CA> {
        db_do!(self.pool, |conn: &Connection| {
            conn.execute(
                "INSERT INTO ca_certificates (name, created_on, valid_until, type, certificate, key, crl_number, parent_id, predecessor_id) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![ca.name, ca.created_on, ca.valid_until, ca.ca_type as u8, ca.cert, ca.key, ca.crl_number, ca.parent_id, ca.predecessor_id],
            )?;
            ca.id = conn.last_insert_rowid();
            Ok(ca)
        })
    }

    /// Record the revocation of an intermediate CA on the CRL of its parent.
    pub(crate) async fn revoke_ca(&self, id: i64, parent_id: i64, serial: Vec<u8>, revoked_at: i64) -> Result<()> {
        db_do!(self.pool, |conn: &Connection| {
            conn.execute(
                "INSERT INTO revocations (ca_id, serial, revoked_at, revoked_ca_id) VALUES (?1, ?2, ?3, ?4)",
                params![parent_id, serial, revoked_at, id],
            )?;
            Ok(())
        })
    }

    pub(crate) async fn set_ca_predecessor(&self, id: i64, predecessor_id: i64) -> Result<()> {
        db_do!(self.pool, |conn: &Connection| {
            conn.execute(
                "UPDATE ca_certificates SET predecessor_id = ?1 WHERE id = ?2",
                params![predecessor_id, id],
            )?;
            Ok(())
        })
    }

    /// Delete a CA from the database
    /// A successor of the CA is relinked to the predecessor of the CA, so the successor chain stays intact.
    pub(crate) async fn delete_ca(&self, id: i64) -> Result<()> {
        db_do!(self.pool, |conn: &Connection| {
            let tx = conn.unchecked_transaction()?;
            let predecessor_id: Option<i64> = tx.query_row(
                "SELECT predecessor_id FROM ca_certificates WHERE id=?1",
                params![id],
                |row| row.get(0),
            ).optional()?.flatten();
            // Unlink first, as a predecessor may only have one successor
            tx.execute("UPDATE ca_certificates SET predecessor_id = NULL WHERE id=?1", params![id])?;
            tx.execute("UPDATE ca_certificates SET predecessor_id = ?1 WHERE predecessor_id=?2", params![predecessor_id, id])?;
            tx.execute("DELETE FROM ca_certificates WHERE id=?1", params![id])?;
            tx.commit()?;
            Ok(())
        })
    }

    pub(crate) async fn get_latest_tls_ca(&self) -> Result<CA> {
        let query = formatcp!("SELECT {CA_COLUMNS} FROM ca_certificates WHERE type = {} AND NOT EXISTS (SELECT 1 FROM revocations r WHERE r.revoked_ca_id = ca_certificates.id) ORDER BY id DESC LIMIT 1", CAType::TLS as u8);
        self.get_ca_by_query(query.to_string(), None).await
    }

    pub(crate) async fn get_latest_ssh_ca(&self) -> Result<CA> {
        let query = formatcp!("SELECT {CA_COLUMNS} FROM ca_certificates WHERE type = {} ORDER BY id DESC LIMIT 1", CAType::SSH as u8);
        self.get_ca_by_query(query.to_string(), None).await
    }

    pub(crate) async fn get_ca_by_id(&self, ca_id: i64) -> Result<CA> {
        let query = formatcp!("SELECT {CA_COLUMNS} FROM ca_certificates WHERE id = ?1");
        self.get_ca_by_query(query.to_string(), Some(ca_id)).await
    }

    /// Retrieve a CA entry from the database. If no ID is specified, the most recent is returned.
    async fn get_ca_by_query(&self, query: String, ca_id: Option<i64>) -> Result<CA> {
        db_do!(self.pool, |conn: &Connection| {
            let mut stmt = conn.prepare(&query)?;
            let mut rows = match ca_id {
                None => stmt.query([])?,
                Some(ca_id) => stmt.query(params![ca_id])?
            };

            let row = rows.next()?.ok_or_else(|| anyhow!("No CA found"))?;
            Ok(CA {
                id: row.get(0)?,
                name: row.get(1).unwrap_or_default(),
                created_on: row.get(2)?,
                valid_until: row.get(3)?,
                ca_type: row.get(4)?,
                cert: row.get(5)?,
                key: row.get(6)?,
                crl_number: row.get(7)?,
                parent_id: row.get(8)?,
                revoked_at: row.get(9)?,
                predecessor_id: row.get(10)?,
            })
        })
    }

    /// Retrieve all CA certificates from the database
    pub(crate) async fn get_all_ca(&self) -> Result<Vec<CA>> {
        db_do!(self.pool, |conn: &Connection| {
            let mut stmt = conn.prepare(formatcp!("SELECT {CA_COLUMNS} FROM ca_certificates ORDER BY id ASC"))?;
            let query = stmt.query([])?;
            Ok(query.map(|row| {
                Ok(CA{
                    id: row.get(0)?,
                    name: row.get(1).unwrap_or_default(),
                    created_on: row.get(2)?,
                    valid_until: row.get(3)?,
                    ca_type: row.get(4)?,
                    cert: row.get(5)?,
                    key: row.get(6)?,
                    crl_number: row.get(7)?,
                    parent_id: row.get(8)?,
                    revoked_at: row.get(9)?,
                predecessor_id: row.get(10)?,
                })
            })
            .collect()?)
        })
    }

    /// Count user certificates that have a specific CA ID
    pub(crate) async fn count_user_certs_by_ca_id(&self, ca_id: i64) -> Result<i64> {
        db_do!(self.pool, |conn: &Connection| {
            Ok(conn.query_row(
                "SELECT COUNT(*) FROM user_certificates WHERE ca_id = ?1",
                params![ca_id],
                |row| row.get(0)
            )?)
        })
    }

    pub(crate) async fn increase_ca_crl_number(&self, ca_id: i64, crl_number: i64) -> Result<()> {
        db_do!(self.pool, |conn: &Connection| {
            Ok(conn.execute(
                "UPDATE ca_certificates SET crl_number = ?1 WHERE id=?2",
                params![crl_number, ca_id]
            ).map(|_| ())?)
        })
    }


    /// Retrieve user certificates from the database
    /// If user_id is Some, only certificates for that user are returned
    /// If ca_id is Some, only certificates signed by that CA are returned
    /// If filter_revoked is Some, only certificates that are (not) revoked are returned
    pub(crate) async fn get_user_certs(&self, user_id: Option<i64>, ca_id: Option<i64>, filter_revoked: Option<bool>) -> Result<Vec<Certificate>> {
        db_do!(self.pool, |conn: &Connection| {
            let mut query = String::from(formatcp!("SELECT {USER_CERT_COLUMNS} FROM user_certificates uc WHERE 1=1"));
            let mut params: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();

            if let Some(id) = user_id {
                query.push_str(" AND uc.user_id = ?");
                params.push(Box::new(id));
            }

            if let Some(id) = ca_id {
                query.push_str(" AND uc.ca_id = ?");
                params.push(Box::new(id));
            }

            if let Some(revoked) = filter_revoked {
                let query_str = match revoked {
                    true => " AND EXISTS (SELECT 1 FROM revocations r WHERE r.revoked_user_cert_id = uc.id)",
                    false => " AND NOT EXISTS (SELECT 1 FROM revocations r WHERE r.revoked_user_cert_id = uc.id)"
                };
                query.push_str(query_str);
            }

            let mut stmt = conn.prepare(&query)?;
            let rows = stmt.query(rusqlite::params_from_iter(params))?;

            let certs = rows.mapped(Certificate::from_row).collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(certs)
        })
    }

    /// Retrieve the certificate's cert data with id from the database
    /// Returns the id of the user the certificate belongs to and the cert data
    pub(crate) async fn get_user_cert_by_id(&self, id: i64) -> Result<Certificate> {
        db_do!(self.pool, |conn: &Connection| {
            let mut stmt = conn.prepare(formatcp!("SELECT {USER_CERT_COLUMNS} FROM user_certificates uc WHERE uc.id = ?1"))?;

            let cert = stmt.query_row(rusqlite::params_from_iter([id]), Certificate::from_row)?;

            Ok(cert)
        })
    }

    /// Retrieve the certificate's cert data with id from the database
    /// Returns the id of the user the certificate belongs to and the cert password
    pub(crate) async fn get_user_cert_password(&self, id: i64) -> Result<(i64, String)> {
        db_do!(self.pool, |conn: &Connection| {
            let mut stmt = conn.prepare("SELECT user_id, password FROM user_certificates WHERE id = ?1")?;

            Ok(stmt.query_row(
                params![id],
                |row| Ok((row.get(0)?, row.get(1).unwrap_or_default())),
            )?)
        })
    }

    /// Insert a new certificate into the database
    /// Adds id to Certificate struct
    pub(crate) async fn insert_user_cert(&self, mut cert: Certificate) -> Result<Certificate> {
        db_do!(self.pool, |conn: &Connection| {
            conn.execute(
                "INSERT INTO user_certificates (name, created_on, valid_until, data, password, type, renew_method, ca_id, user_id) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![cert.name, cert.created_on, cert.valid_until, cert.data.as_bytes(), cert.password, cert.certificate_type as u8, cert.renew_method as u8, cert.ca_id, cert.user_id],
            )?;

            cert.id = conn.last_insert_rowid();

            Ok(cert)
        })
    }

    /// Delete a certificate from the database
    pub(crate) async fn delete_user_cert(&self, id: i64) -> Result<()> {
        db_do!(self.pool, |conn: &Connection| {
            Ok(conn.execute(
                "DELETE FROM user_certificates WHERE id=?1",
                params![id]
            ).map(|_| ())?)
        })
    }

    pub(crate) async fn update_cert_renew_method(&self, id: i64, renew_method: CertificateRenewMethod) -> Result<()> {
        db_do!(self.pool, |conn: &Connection| {
            Ok(conn.execute(
                "UPDATE user_certificates SET renew_method = ?1 WHERE id=?2",
                params![renew_method as u8, id]
            ).map(|_| ())?)
        })
    }

    pub(crate) async fn clear_cert_renewal_failure(&self, id: i64) -> Result<()> {
        db_do!(self.pool, |conn: &Connection| {
            Ok(conn.execute(
                "UPDATE user_certificates SET renewal_error = NULL WHERE id=?1",
                params![id]
            ).map(|_| ())?)
        })
    }

    pub(crate) async fn set_cert_renewal_failure(&self, id: i64, error: String) -> Result<()> {
        db_do!(self.pool, |conn: &Connection| {
            Ok(conn.execute(
                "UPDATE user_certificates SET renewal_error = ?1 WHERE id=?2",
                params![error, id]
            ).map(|_| ())?)
        })
    }

    /// Returns false if the certificate was already revoked, which keeps the original revocation time.
    pub(crate) async fn revoke_user_cert(&self, id: i64, ca_id: i64, serial: Vec<u8>) -> Result<bool> {
        db_do!(self.pool, |conn: &Connection| {
            let inserted = conn.execute(
                "INSERT INTO revocations (ca_id, serial, revoked_at, revoked_user_cert_id) VALUES (?1, ?2, ?3, ?4) ON CONFLICT(revoked_user_cert_id) DO NOTHING",
                params![ca_id, serial, chrono::Utc::now().timestamp(), id]
            )?;
            Ok(inserted > 0)
        })
    }

    /// Serials the CA already has an entry for are skipped, so importing the same CRL twice is harmless.
    pub(crate) async fn insert_crl_revocations(&self, ca_id: i64, revocations: Vec<(Vec<u8>, i64)>) -> Result<usize> {
        db_do!(self.pool, |conn: &Connection| {
            let tx = conn.unchecked_transaction()?;
            let inserted = insert_missing_revocations(&tx, ca_id, revocations)?;
            tx.commit()?;
            Ok(inserted)
        })
    }

    /// Entries outlive the deletion of the revoked certificate or CA.
    pub(crate) async fn get_revocations(&self, ca_id: i64) -> Result<Vec<(Vec<u8>, i64)>> {
        db_do!(self.pool, |conn: &Connection| {
            let mut stmt = conn.prepare("SELECT serial, MIN(revoked_at) FROM revocations WHERE ca_id = ?1 GROUP BY serial ORDER BY MIN(revoked_at), serial")?;
            let rows = stmt.query(params![ca_id])?;
            Ok(rows.map(|row| Ok((row.get(0)?, row.get(1)?))).collect()?)
        })
    }

    /// Add a new user to the database
    pub(crate) async fn insert_user(&self, mut user: User) -> Result<User> {
        db_do!(self.pool, |conn: &Connection| {
            conn.execute(
                "INSERT INTO users (name, email, password_hash, oidc_id, role) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![user.name, user.email, user.password_hash.clone().map(|hash| hash.to_string()), user.oidc_id, user.role as u8],
            )?;

            user.id = conn.last_insert_rowid();

            Ok(user)
        })
    }

    /// Delete a user from the database
    pub(crate) async fn delete_user(&self, id: i64) -> Result<()> {
        db_do!(self.pool, |conn: &Connection| {
            Ok(conn.execute(
                "DELETE FROM users WHERE id=?1",
                params![id]
            ).map(|_| ())?)
        })
    }

    /// Update a user in the database
    pub(crate) async fn update_user(&self, user: User) -> Result<()> {
        db_do!(self.pool, |conn: &Connection| {
            Ok(conn.execute(
                "UPDATE users SET name = ?1, email =?2 WHERE id=?3",
                params![user.name, user.email, user.id]
            ).map(|_| ())?)
        })
    }

    /// Return a user entry by id from the database
    pub(crate) async fn get_user(&self, id: i64) -> Result<User> {
        db_do!(self.pool, |conn: &Connection| {
            Ok(conn.query_row(
                "SELECT id, name, email, password_hash, oidc_id, role FROM users WHERE id=?1",
                params![id],
                |row| {
                    let role_number: u8 = row.get(5)?;
                    Ok(User {
                        id: row.get(0)?,
                        name: row.get(1)?,
                        email: row.get(2)?,
                        password_hash: row.get(3).ok(),
                        oidc_id: row.get(4).ok(),
                        role: UserRole::try_from(role_number).unwrap(),
                    })
                }
            )?)
        })
    }

    /// Return a user entry by email from the database
    pub(crate) async fn get_user_by_email(&self, email: String) -> Result<User> {
        db_do!(self.pool, |conn: &Connection| {
            Ok(conn.query_row(
                "SELECT id, name, email, password_hash, oidc_id, role FROM users WHERE email=?1",
                params![email],
                |row| {
                    let role_number: u8 = row.get(5)?;
                    Ok(User {
                        id: row.get(0)?,
                        name: row.get(1)?,
                        email: row.get(2)?,
                        password_hash: row.get(3).ok(),
                        oidc_id: row.get(4).ok(),
                        role: UserRole::try_from(role_number).map_err(|_| rusqlite::Error::QueryReturnedNoRows)?,
                    })
                }
            )?)
        })
    }

    /// Return all users from the database
    pub(crate) async fn get_all_user(&self) -> Result<Vec<User>> {
        db_do!(self.pool, |conn: &Connection| {
            let mut stmt = conn.prepare("SELECT id, name, email, role FROM users")?;
            let query = stmt.query([])?;
            Ok(query.map(|row| {
                    Ok(User {
                        id: row.get(0)?,
                        name: row.get(1)?,
                        email: row.get(2)?,
                        password_hash: None,
                        oidc_id: None,
                        role: row.get(3)?
                    })
                })
                .collect()?)
        })
    }

    /// Set a new password for a user
    /// The password needs to be hashed already
    pub(crate) async fn set_user_password(&self, id: i64, password_hash: Password) -> Result<()> {
        db_do!(self.pool, |conn: &Connection| {
            Ok(conn.execute(
                "UPDATE users SET password_hash = ?1 WHERE id=?2",
                params![password_hash.to_string(), id]
            ).map(|_| ())?)
        })
    }

    #[cfg(feature = "test-mode")]
    pub(crate) async fn set_stored_password(&self, email: String, stored_password: String) -> Result<()> {
        db_do!(self.pool, |conn: &Connection| {
            Ok(conn.execute(
                "UPDATE users SET password_hash = ?1 WHERE email=?2",
                params![stored_password, email]
            ).map(|_| ())?)
        })
    }

    pub(crate) async fn unset_user_password(&self, id: i64) -> Result<()> {
        db_do!(self.pool, |conn: &Connection| {
            Ok(conn.execute(
                "UPDATE users SET password_hash = NULL WHERE id=?1",
                params![id]
            ).map(|_| ())?)
        })
    }

    /// Register a user with an OIDC ID:
    /// If the user does not exist, a new user is created.
    /// If the user already exists and has matching OIDC ID, nothing is done.
    /// If the user already exists but has no OIDC ID, the OIDC ID is added if `link_by_email` is set.
    /// If the user already exists but has a different OIDC ID, an error is returned.
    /// The function adds the user id and role to the User struct
    pub(crate) async fn register_oidc_user(&self, mut user: User, link_by_email: bool) -> Result<User> {
        db_do!(self.pool, |conn: &Connection| {
            let existing_oidc_user_option: Option<(i64, UserRole)> = conn.query_row(
                "SELECT id, role FROM users WHERE oidc_id=?1",
                params![user.oidc_id],
                |row| Ok((row.get(0)?, row.get(1)?))
            ).ok();

            if let Some(existing_oidc_user) = existing_oidc_user_option {
                trace!("User with OIDC_ID {:?} already exists", user.oidc_id);
                user.id = existing_oidc_user.0;
                user.role = existing_oidc_user.1;
                Ok(user)
            } else {
                debug!("User with OIDC_ID {:?} does not exists", user.oidc_id);
                let existing_local_user_option = conn.query_row(
                    "SELECT id, oidc_id, role FROM users WHERE email=?1",
                    params![user.email],
                    |row| {
                        let id = row.get(0)?;
                        let oidc_id: Option<String> = row.get(1)?;
                        let role = row.get(2)?;
                        Ok((id, oidc_id, role))
                    }
                ).ok();
                if let Some(existing_local_user_option) = existing_local_user_option {
                    debug!("OIDC user matched with local account {:?}", existing_local_user_option.0);
                    if existing_local_user_option.1.is_some() {
                        warn!("OIDC user matched with local account but has different OIDC ID already");
                        Err(anyhow!("OIDC Subject ID mismatch"))
                    } else if !link_by_email {
                        warn!("OIDC user matched with local account, but the OIDC provider did not verify the email");
                        Err(anyhow!("OIDC email is not verified"))
                    } else {
                        debug!("Adding OIDC_ID {:?} to local account {:?}", user.oidc_id, existing_local_user_option.0);
                        conn.execute(
                            "UPDATE users SET oidc_id = ?1 WHERE id=?2",
                            params![user.oidc_id, existing_local_user_option.0]
                        )?;
                        user.id = existing_local_user_option.0;
                        user.role = existing_local_user_option.2;
                        Ok(user)
                    }
                } else {
                    debug!("New local account is created for OIDC user");
                    conn.execute(
                        "INSERT INTO users (name, email, password_hash, oidc_id, role) VALUES (?1, ?2, ?3, ?4, ?5)",
                        params![user.name, user.email, user.password_hash.clone().map(|hash| hash.to_string()), user.oidc_id, user.role as u8],
                    )?;
                    user.id = conn.last_insert_rowid();
                    Ok(user)
                }
            }
        })
    }

    /// Check if the database is setup
    /// Returns true if the database contains at least one user
    /// Returns false if the database is empty
    pub(crate) async fn is_setup(&self) -> Result<()> {
        db_do!(self.pool, |conn: &Connection| {
            Ok(conn.query_row(
                "SELECT id FROM users",
                [],
                |_| Ok(())
            )?)
        })
    }

    /// Insert a new API token, returns its id. Only takes the hash, the token itself is never stored.
    pub(crate) async fn insert_api_token(
        &self,
        name: String,
        user_id: i64,
        token_hash: [u8; 32],
        created_on: i64,
        expires_on: i64,
    ) -> Result<i64> {
        db_do!(self.pool, |conn: &Connection| {
            conn.execute(
                "INSERT INTO api_tokens (name, user_id, token_hash, created_on, expires_on) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![name, user_id, token_hash, created_on, expires_on],
            )?;
            Ok(conn.last_insert_rowid())
        })
    }

    /// Return all API tokens, without their hashes
    pub(crate) async fn get_all_api_tokens(&self) -> Result<Vec<ApiToken>> {
        db_do!(self.pool, |conn: &Connection| {
            let mut stmt = conn.prepare("SELECT id, name, user_id, created_on, expires_on, last_used_on FROM api_tokens ORDER BY id")?;
            let query = stmt.query([])?;
            Ok(query.map(|row| {
                    Ok(ApiToken {
                        id: row.get(0)?,
                        name: row.get(1)?,
                        user_id: row.get(2)?,
                        created_on: row.get(3)?,
                        expires_on: row.get(4)?,
                        last_used_on: row.get(5)?,
                    })
                })
                .collect()?)
        })
    }

    /// Delete an API token, returns false if it does not exist
    pub(crate) async fn delete_api_token(&self, id: i64) -> Result<bool> {
        db_do!(self.pool, |conn: &Connection| {
            Ok(conn.execute("DELETE FROM api_tokens WHERE id=?1", params![id])? > 0)
        })
    }

    /// Return the id and current role of the user an unexpired API token belongs to
    pub(crate) async fn authenticate_api_token(&self, token_hash: [u8; 32], now: i64) -> Result<Option<(i64, UserRole)>> {
        db_do!(self.pool, |conn: &Connection| {
            let token: Option<(i64, Option<i64>, i64, UserRole)> = conn.query_row(
                "SELECT t.id, t.last_used_on, u.id, u.role FROM api_tokens t JOIN users u ON u.id = t.user_id \
                 WHERE t.token_hash = ?1 AND t.expires_on > ?2",
                params![token_hash, now],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            ).optional()?;
            let Some((id, last_used_on, user_id, role)) = token else { return Ok(None) };

            if last_used_on.is_none_or(|last_used_on| now - last_used_on >= API_TOKEN_LAST_USED_INTERVAL_MS)
                && let Err(e) = conn.execute("UPDATE api_tokens SET last_used_on = ?1 WHERE id = ?2", params![now, id]) {
                warn!(token_id = id, "Could not record the use of an API token: {e}");
            }
            Ok(Some((user_id, role)))
        })
    }

    pub(crate) async fn insert_acme_account(
        &self,
        name: String,
        allowed_domains: String,
        eab_kid: String,
        eab_hmac_key: Vec<u8>,
        ca_id: i64,
        user_id: i64,
        auto_validate: bool,
    ) -> Result<AcmeAccount> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)?
            .as_millis() as i64;

        let id = db_do!(self.pool, |conn: &Connection| {
            conn.execute(
                "INSERT INTO acme_accounts (name, allowed_domains, eab_kid, eab_hmac_key, status, ca_id, contacts, created_on, user_id, auto_validate) \
                 VALUES (?1, ?2, ?3, ?4, 'pending', ?5, '', ?6, ?7, ?8)",
                params![name, allowed_domains, eab_kid, eab_hmac_key, ca_id, now, user_id, auto_validate],
            )?;
            Ok::<i64, anyhow::Error>(conn.last_insert_rowid())
        })?;
        self.get_acme_account(id).await
    }

    pub(crate) async fn get_acme_account(&self, id: i64) -> Result<AcmeAccount> {
        db_do!(self.pool, |conn: &Connection| {
            Ok(conn.query_row(
                "SELECT id, name, allowed_domains, eab_kid, eab_hmac_key, acme_jwk, status, ca_id, contacts, created_on, user_id, auto_validate \
                 FROM acme_accounts WHERE id = ?1",
                params![id],
                acme_account_from_row,
            )?)
        })
    }

    pub(crate) async fn get_acme_account_by_eab_kid(&self, eab_kid: String) -> Result<AcmeAccount> {
        db_do!(self.pool, |conn: &Connection| {
            Ok(conn.query_row(
                "SELECT id, name, allowed_domains, eab_kid, eab_hmac_key, acme_jwk, status, ca_id, contacts, created_on, user_id, auto_validate \
                 FROM acme_accounts WHERE eab_kid = ?1",
                params![eab_kid],
                acme_account_from_row,
            )?)
        })
    }

    pub(crate) async fn get_all_acme_accounts(&self) -> Result<Vec<AcmeAccount>> {
        db_do!(self.pool, |conn: &Connection| {
            let mut stmt = conn.prepare(
                "SELECT id, name, allowed_domains, eab_kid, eab_hmac_key, acme_jwk, status, ca_id, contacts, created_on, user_id, auto_validate \
                 FROM acme_accounts ORDER BY id ASC",
            )?;
            let rows = stmt.query([])?;
            Ok(rows
                .mapped(acme_account_from_row)
                .collect::<rusqlite::Result<Vec<_>>>()?)
        })
    }

    pub(crate) async fn update_acme_account(
        &self,
        id: i64,
        name: Option<String>,
        allowed_domains: Option<String>,
        ca_id: Option<Option<i64>>,
        status: Option<String>,
        auto_validate: Option<bool>,
    ) -> Result<()> {
        db_do!(self.pool, |conn: &Connection| {
            let mut set_clauses: Vec<String> = Vec::new();
            let mut params_boxed: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();

            if let Some(ref v) = name {
                set_clauses.push(format!("name = ?{}", params_boxed.len() + 1));
                params_boxed.push(Box::new(v.clone()));
            }
            if let Some(ref v) = allowed_domains {
                set_clauses.push(format!("allowed_domains = ?{}", params_boxed.len() + 1));
                params_boxed.push(Box::new(v.clone()));
            }
            if let Some(ref v) = ca_id {
                set_clauses.push(format!("ca_id = ?{}", params_boxed.len() + 1));
                params_boxed.push(Box::new(*v));
            }
            if let Some(ref v) = status {
                set_clauses.push(format!("status = ?{}", params_boxed.len() + 1));
                params_boxed.push(Box::new(v.clone()));
            }
            if let Some(v) = auto_validate {
                set_clauses.push(format!("auto_validate = ?{}", params_boxed.len() + 1));
                params_boxed.push(Box::new(v as i64));
            }

            if set_clauses.is_empty() {
                return Ok(());
            }

            let id_param_idx = params_boxed.len() + 1;
            params_boxed.push(Box::new(id));

            let query = format!(
                "UPDATE acme_accounts SET {} WHERE id = ?{}",
                set_clauses.join(", "),
                id_param_idx,
            );

            conn.execute(&query, rusqlite::params_from_iter(params_boxed))?;
            Ok(())
        })
    }

    pub(crate) async fn set_acme_account_jwk(
        &self,
        id: i64,
        jwk: String,
        contacts: String,
        jwk_thumbprint: String,
    ) -> Result<()> {
        db_do!(self.pool, |conn: &Connection| {
            conn.execute(
                "UPDATE acme_accounts SET acme_jwk = ?1, contacts = ?2, status = 'valid', jwk_thumbprint = ?4 WHERE id = ?3",
                params![jwk, contacts, id, jwk_thumbprint],
            )?;
            Ok(())
        })
    }

    pub(crate) async fn get_acme_account_by_jwk_thumbprint(&self, thumbprint: String) -> Result<AcmeAccount> {
        db_do!(self.pool, |conn: &Connection| {
            Ok(conn.query_row(
                "SELECT id, name, allowed_domains, eab_kid, eab_hmac_key, acme_jwk, status, ca_id, contacts, created_on, user_id, auto_validate \
                 FROM acme_accounts WHERE jwk_thumbprint = ?1",
                params![thumbprint],
                acme_account_from_row,
            )?)
        })
    }

    pub(crate) async fn insert_acme_order(
        &self,
        account_id: i64,
        identifiers: String,
        not_after: i64,
        expires: i64,
        client_ip: Option<String>,
    ) -> Result<i64> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64;

        db_do!(self.pool, |conn: &Connection| {
            conn.execute(
                "INSERT INTO acme_orders (account_id, status, identifiers, not_after, expires, created_on, client_ip) \
                 VALUES (?1, 'pending', ?2, ?3, ?4, ?5, ?6)",
                params![account_id, identifiers, not_after, expires, now, client_ip],
            )?;
            Ok(conn.last_insert_rowid())
        })
    }

    pub(crate) async fn count_recent_orders_for_account(&self, account_id: i64, window_ms: i64) -> Result<i64> {
        let cutoff = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64
            - window_ms;

        db_do!(self.pool, |conn: &Connection| {
            let count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM acme_orders WHERE account_id = ?1 AND created_on > ?2",
                params![account_id, cutoff],
                |row| row.get(0),
            )?;
            Ok(count)
        })
    }

    pub(crate) async fn get_acme_order(&self, id: i64) -> Result<AcmeOrderRow> {
        db_do!(self.pool, |conn: &Connection| {
            Ok(conn.query_row(
                "SELECT id, account_id, status, identifiers, not_after, expires, certificate_id, created_on, client_ip, error \
                 FROM acme_orders WHERE id = ?1",
                params![id],
                order_row_from_row,
            )?)
        })
    }

    pub(crate) async fn update_acme_order_status(
        &self,
        id: i64,
        status: String,
        certificate_id: Option<i64>,
        error: Option<String>,
    ) -> Result<()> {
        db_do!(self.pool, |conn: &Connection| {
            conn.execute(
                "UPDATE acme_orders SET status = ?1, certificate_id = ?2, error = ?3 WHERE id = ?4",
                params![status, certificate_id, error, id],
            )?;
            Ok(())
        })
    }

    pub(crate) async fn get_all_acme_orders(&self) -> Result<Vec<AdminAcmeOrder>> {
        db_do!(self.pool, |conn: &Connection| {
            let mut stmt = conn.prepare(
                "SELECT o.id, o.account_id, a.name, o.status, o.identifiers, \
                        o.not_after, o.expires, o.certificate_id, o.created_on, o.client_ip, o.error \
                 FROM acme_orders o \
                 JOIN acme_accounts a ON o.account_id = a.id \
                 ORDER BY o.id ASC",
            )?;
            let rows = stmt.query([])?;
            Ok(rows.mapped(|row| {
                let identifiers_json: String = row.get(4)?;
                let identifiers: Vec<AcmeIdentifier> = serde_json::from_str(&identifiers_json)
                    .map_err(|e| rusqlite::Error::FromSqlConversionFailure(
                        4,
                        rusqlite::types::Type::Text,
                        Box::new(e),
                    ))?;
                Ok(AdminAcmeOrder {
                    id: row.get(0)?,
                    account_id: row.get(1)?,
                    account_name: row.get(2)?,
                    status: row.get(3)?,
                    identifiers,
                    not_after: row.get(5)?,
                    expires: row.get(6)?,
                    certificate_id: row.get(7)?,
                    created_on: row.get(8)?,
                    client_ip: row.get(9)?,
                    error: row.get(10)?,
                })
            }).collect::<rusqlite::Result<Vec<_>>>()?)
        })
    }

    pub(crate) async fn get_orders_by_account(&self, account_id: i64) -> Result<Vec<AcmeOrderRow>> {
        db_do!(self.pool, |conn: &Connection| {
            let mut stmt = conn.prepare(
                "SELECT id, account_id, status, identifiers, not_after, expires, certificate_id, created_on, client_ip, error \
                 FROM acme_orders WHERE account_id = ?1 ORDER BY id ASC",
            )?;
            let rows = stmt.query(params![account_id])?;
            Ok(rows
                .mapped(order_row_from_row)
                .collect::<rusqlite::Result<Vec<_>>>()?)
        })
    }

    pub(crate) async fn update_acme_order_identifier_status(
        &self,
        order_id: i64,
        domain_idx: usize,
        status: String,
    ) -> Result<()> {
        let path = format!("$[{domain_idx}].status");
        db_do!(self.pool, |conn: &Connection| {
            conn.execute(
                "UPDATE acme_orders SET identifiers = json_set(identifiers, ?1, ?2) WHERE id = ?3",
                params![path, status, order_id],
            )?;
            Ok(())
        })
    }

    pub(crate) async fn cleanup_expired_orders(&self) -> Result<()> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64;

        db_do!(self.pool, |conn: &Connection| {
            conn.execute(
                "DELETE FROM acme_orders WHERE expires < ?1",
                params![now],
            )?;
            Ok(())
        })
    }

    pub(crate) async fn insert_acme_nonce(&self, nonce: String) -> Result<()> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64;

        db_do!(self.pool, |conn: &Connection| {
            conn.execute(
                "INSERT INTO acme_nonces (nonce, created_on) VALUES (?1, ?2)",
                params![nonce, now],
            )?;
            Ok(())
        })
    }

    pub(crate) async fn validate_and_delete_nonce(&self, nonce: String) -> Result<bool> {
        let cutoff = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64
            - 3_600_000; // 1 hour TTL

        db_do!(self.pool, |conn: &Connection| {
            let rows_affected = conn.execute(
                "DELETE FROM acme_nonces WHERE nonce = ?1 AND created_on > ?2",
                params![nonce, cutoff],
            )?;
            Ok(rows_affected > 0)
        })
    }

    pub(crate) async fn check_cert_acme_account(&self, cert_id: i64, acme_account_id: i64) -> Result<bool> {
        db_do!(self.pool, |conn: &Connection| {
            let count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM user_certificates WHERE id = ?1 AND acme_account_id = ?2",
                params![cert_id, acme_account_id],
                |row| row.get(0),
            )?;
            Ok(count > 0)
        })
    }

    pub(crate) async fn set_cert_serial(&self, cert_id: i64, serial_hex: String) -> Result<()> {
        db_do!(self.pool, |conn: &Connection| {
            conn.execute(
                "UPDATE user_certificates SET serial_hex = ?1 WHERE id = ?2",
                params![serial_hex, cert_id],
            )?;
            Ok(())
        })
    }

    pub(crate) async fn get_cert_id_by_serial_hex(&self, serial_hex: String) -> Result<Option<i64>> {
        db_do!(self.pool, |conn: &Connection| {
            let result = conn.query_row(
                "SELECT id FROM user_certificates WHERE serial_hex = ?1",
                params![serial_hex],
                |row| row.get::<_, i64>(0),
            );
            match result {
                Ok(id) => Ok(Some(id)),
                Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
                Err(e) => Err(anyhow::anyhow!(e)),
            }
        })
    }

    pub(crate) async fn set_cert_acme_account(&self, cert_id: i64, acme_account_id: i64) -> Result<()> {
        db_do!(self.pool, |conn: &Connection| {
            conn.execute(
                "UPDATE user_certificates SET acme_account_id = ?1 WHERE id = ?2",
                params![acme_account_id, cert_id],
            )?;
            Ok(())
        })
    }

    pub(crate) async fn cleanup_old_nonces(&self) -> Result<()> {
        let cutoff = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64
            - 3_600_000; // 1 hour in milliseconds

        db_do!(self.pool, |conn: &Connection| {
            conn.execute(
                "DELETE FROM acme_nonces WHERE created_on < ?1",
                params![cutoff],
            )?;
            Ok(())
        })
    }
}

fn acme_account_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AcmeAccount> {
    Ok(AcmeAccount {
        id: row.get(0)?,
        name: row.get(1)?,
        allowed_domains: row.get(2)?,
        eab_kid: row.get(3)?,
        eab_hmac_key: row.get(4)?,
        acme_jwk: row.get(5)?,
        status: row.get(6)?,
        ca_id: row.get(7)?,
        contacts: row.get::<_, Option<String>>(8)?.unwrap_or_default(),
        created_on: row.get(9)?,
        user_id: row.get(10)?,
        auto_validate: row.get::<_, i64>(11).unwrap_or(0) != 0,
    })
}

fn order_row_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AcmeOrderRow> {
    Ok(AcmeOrderRow {
        id: row.get(0)?,
        account_id: row.get(1)?,
        status: row.get(2)?,
        identifiers: row.get(3)?,
        not_after: row.get(4)?,
        expires: row.get(5)?,
        certificate_id: row.get(6)?,
        created_on: row.get(7)?,
        client_ip: row.get(8)?,
        error: row.get(9)?,
    })
}

/// Copy the revocations recorded in the old revoked_at column into the revocations table.
/// The database does not store serial numbers, so they are read from the certificates.
fn backfill_revocations(tx: &Transaction) -> HookResult {
    let mut stmt = tx.prepare("SELECT id, name, type, data, password, ca_id, revoked_at FROM user_certificates WHERE revoked_at IS NOT NULL")?;
    let mut rows = stmt.query([])?;
    let mut unreadable = Vec::new();
    let mut unreadable_ids = Vec::new();
    while let Some(row) = rows.next()? {
        let id: i64 = row.get("id")?;
        let name: Name = row.get("name")?;
        let data = cert_data_from_raw(row.get("type")?, row.get("data")?);
        let password: Option<String> = row.get("password")?;

        let serial = match cert_data_serial(&data, &password.unwrap_or_default(), &name.to_string()) {
            Ok(serial) => serial,
            Err(e) => {
                unreadable.push(format!("  - certificate {id} \"{name}\": {e}"));
                unreadable_ids.push(id);
                continue;
            }
        };
        tx.execute(
            "INSERT INTO revocations (ca_id, serial, revoked_at, revoked_user_cert_id) VALUES (?1, ?2, ?3, ?4)",
            params![row.get::<_, i64>("ca_id")?, serial, row.get::<_, i64>("revoked_at")?, id],
        )?;
    }

    // The next migration drops revoked_at, so skipping these would turn them back into active certificates
    if !unreadable.is_empty() {
        error!(
            "The database upgrade stopped, and the database was left unchanged.\n\
            The serial number of these revoked certificates cannot be read, so they cannot be kept as revoked:\n\
            {}\n\
            The previous version could not put them on a CRL or KRL either, so they were never published as revoked.\n\
            To continue:\n\
            \x20 1. Go back to the VaulTLS version you used before. Your data works with it unchanged.\n\
            \x20 2. Delete the certificates listed above in the web UI. If one of them is still in use, stop trusting it\n\
            \x20    in another way, for example by moving its users to a new CA.\n\
            \x20 3. Upgrade again.\n\
            Alternatively, with VaulTLS stopped and a backup of database.db3, delete them with\n\
            \x20 sqlite3 database.db3 \"DELETE FROM user_certificates WHERE id IN ({});\"\n\
            (an encrypted database needs sqlcipher and VAULTLS_DB_SECRET instead).",
            unreadable.join("\n"),
            unreadable_ids.iter().map(i64::to_string).collect::<Vec<_>>().join(", "),
        );
        return Err(HookError::Hook(format!("{} revoked certificates have unreadable serial numbers, see the error above", unreadable.len())));
    }

    info!("Migrated revoked certificates to the revocations table");
    Ok(())
}

fn insert_missing_revocations(conn: &Connection, ca_id: i64, revocations: Vec<(Vec<u8>, i64)>) -> rusqlite::Result<usize> {
    let mut stmt = conn.prepare(
        "INSERT INTO revocations (ca_id, serial, revoked_at) SELECT ?1, ?2, ?3 \
         WHERE NOT EXISTS (SELECT 1 FROM revocations WHERE ca_id = ?1 AND serial = ?2)"
    )?;
    let mut inserted = 0;
    for (serial, revoked_at) in revocations {
        inserted += stmt.execute(params![ca_id, serial, revoked_at])?;
    }
    Ok(inserted)
}

/// Imported CRLs used to be stored as uploaded, without copying their entries into the revocations table,
/// so renewing the CRL would drop them. Runs once, as VaulTLS's own CRLs must not become a source of
/// revocations later: a revoke_ca that saved the parent CRL but failed to record it is meant to stay retryable.
fn copy_stored_crl_revocations(tx: &Transaction) -> HookResult {
    let mut stmt = tx.prepare("SELECT id, crl_number FROM ca_certificates WHERE type = ?1")?;
    let cas: Vec<(i64, i64)> = stmt.query_map(params![CAType::TLS as u8], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;

    for (ca_id, crl_number) in cas {
        let crl_bytes = match retrieve_crl(ca_id) {
            Ok(crl_bytes) => crl_bytes,
            Err(e) if e.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) => continue,
            Err(e) => return Err(HookError::Hook(format!("Could not read the CRL of CA {ca_id}: {e}"))),
        };
        let crl = match parse_stored_crl(&crl_bytes) {
            Ok(crl) => crl,
            Err(e) => {
                // Clients could not read it either, so a fresh CRL loses nothing, but keep it for the admin
                let backup_path = back_up_crl(ca_id).map_err(|e| HookError::Hook(format!("Could not back up the CRL of CA {ca_id}: {e}")))?;
                error!(ca_id, backup_path, "Stored CRL is unreadable, moved it aside so a new one is signed: {e}");
                continue;
            }
        };

        let inserted = insert_missing_revocations(tx, ca_id, crl.revocations)?;
        if inserted > 0 {
            info!(ca_id, inserted, "Copied revocations from stored CRL");
        }
        if crl.crl_number > crl_number {
            tx.execute("UPDATE ca_certificates SET crl_number = ?1 WHERE id = ?2", params![crl.crl_number, ca_id])?;
        }
        // Imported PEM CRLs were stored as PEM, but the file is served as DER
        if crl.der != crl_bytes {
            save_crl(crl.der, ca_id).map_err(|e| HookError::Hook(format!("Could not save the CRL of CA {ca_id}: {e}")))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::api_token::{generate_api_token, hash_api_token};

    async fn db_with_user() -> (VaulTLSDB, i64) {
        let db = VaulTLSDB::new(false, true).unwrap();
        let user = db.insert_user(User {
            id: -1,
            name: "test".to_string(),
            email: "test@example.com".to_string(),
            password_hash: None,
            oidc_id: None,
            role: UserRole::Admin,
        }).await.unwrap();
        (db, user.id)
    }

    async fn last_used_on(db: &VaulTLSDB) -> Option<i64> {
        db.get_all_api_tokens().await.unwrap()[0].last_used_on
    }

    #[tokio::test]
    async fn api_token_expires() {
        let (db, user_id) = db_with_user().await;
        let hash = hash_api_token(&generate_api_token());
        db.insert_api_token("ci".to_string(), user_id, hash, 0, 1000).await.unwrap();

        assert_eq!(db.authenticate_api_token(hash, 999).await.unwrap(), Some((user_id, UserRole::Admin)));
        assert_eq!(db.authenticate_api_token(hash, 1000).await.unwrap(), None);
        assert_eq!(db.authenticate_api_token(hash_api_token("vtls_wrong"), 999).await.unwrap(), None);
    }

    #[tokio::test]
    async fn api_token_last_use_is_written_at_most_once_a_minute() {
        let (db, user_id) = db_with_user().await;
        let hash = hash_api_token(&generate_api_token());
        db.insert_api_token("ci".to_string(), user_id, hash, 0, 1_000_000).await.unwrap();
        assert_eq!(last_used_on(&db).await, None);

        for (now, expected) in [(1_000, 1_000), (60_999, 1_000), (61_000, 61_000)] {
            db.authenticate_api_token(hash, now).await.unwrap().unwrap();
            assert_eq!(last_used_on(&db).await, Some(expected));
        }
    }

    #[tokio::test]
    async fn deleting_a_user_deletes_its_api_tokens() {
        let (db, user_id) = db_with_user().await;
        let hash = hash_api_token(&generate_api_token());
        db.insert_api_token("ci".to_string(), user_id, hash, 0, 1000).await.unwrap();

        db.delete_user(user_id).await.unwrap();
        assert!(db.get_all_api_tokens().await.unwrap().is_empty());

        // SQLite reuses the id of the deleted user, the token must not work for the new one
        let (name, email) = ("new".to_string(), "new@example.com".to_string());
        let new_user = db.insert_user(User { id: -1, name, email, password_hash: None, oidc_id: None, role: UserRole::Admin }).await.unwrap();
        assert_eq!(new_user.id, user_id);
        assert_eq!(db.authenticate_api_token(hash, 1).await.unwrap(), None);
    }

    #[tokio::test]
    async fn database_does_not_contain_the_api_token() {
        let (db, user_id) = db_with_user().await;
        let token = generate_api_token();
        db.insert_api_token("name-of-the-token".to_string(), user_id, hash_api_token(&token), 0, 1000).await.unwrap();
        db.authenticate_api_token(hash_api_token(&token), 1).await.unwrap().unwrap();

        let path = std::env::temp_dir().join(format!("vaultls-test-{}.db3", uuid::Uuid::new_v4()));
        db.pool.get().unwrap().execute("VACUUM INTO ?1", params![path.to_str().unwrap()]).unwrap();
        let content = fs::read(&path).unwrap();
        fs::remove_file(&path).unwrap();

        let contains = |needle: &[u8]| content.windows(needle.len()).any(|window| window == needle);
        assert!(contains(b"name-of-the-token"));
        assert!(contains(&hash_api_token(&token)));
        assert!(!contains(token.strip_prefix("vtls_").unwrap().as_bytes()));
    }
}
