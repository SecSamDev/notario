//! Untrusted certificate lines and blobs (a `-cert.pub` read back for renewal): parsing either
//! refuses them or returns bounded values; it never panics.
#![no_main]

use libfuzzer_sys::fuzz_target;
use notario_core::ssh::cert;

fuzz_target!(|data: &[u8]| {
    if let Ok(c) = cert::parse_blob(data) {
        assert!(c.principals.len() <= cert::MAX_PRINCIPALS);
        assert!(c.ca_key.len() <= data.len());
    }
    if let Ok(line) = std::str::from_utf8(data) {
        let _ = cert::parse_line(line);
    }
});
