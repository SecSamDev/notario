-- When a revoked certificate's key is known or suspected to have been compromised (seconds since
-- the epoch). Set only with the keyCompromise reason; written to the CRL as invalidityDate.
ALTER TABLE certificates ADD COLUMN invalidity_at INTEGER;
