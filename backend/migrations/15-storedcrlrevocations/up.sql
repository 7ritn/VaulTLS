-- The entries of stored CRLs are copied into revocations by a hook on this migration (see db.rs).
CREATE INDEX idx_revocations_ca_id_serial ON revocations(ca_id, serial);
