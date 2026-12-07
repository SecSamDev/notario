-- What the scanner negotiated with each endpoint: the TLS version and the key-exchange group
-- (e.g. X25519MLKEM768, a hybrid post-quantum group). NULL until the next successful scan.
ALTER TABLE endpoints ADD COLUMN tls_version TEXT;
ALTER TABLE endpoints ADD COLUMN kx_group TEXT;
