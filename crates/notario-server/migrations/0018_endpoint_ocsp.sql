-- Whether the endpoint stapled an OCSP response in the last successful scan. NULL until then.
ALTER TABLE endpoints ADD COLUMN ocsp_stapled INTEGER;
