//! Public keys pasted by users: neither parser may panic, and what parses must round-trip.
#![no_main]

use libfuzzer_sys::fuzz_target;
use notario_core::ssh::SshPublicKey;

fuzz_target!(|data: &[u8]| {
    if let Ok(k) = SshPublicKey::from_blob(data) {
        assert_eq!(k.blob(), data);
        let again = SshPublicKey::parse_line(&k.to_line()).expect("a parsed key must parse again");
        assert_eq!(again.blob(), data);
    }
    if let Ok(line) = std::str::from_utf8(data)
        && let Ok(k) = SshPublicKey::parse_line(line)
    {
        assert_eq!(SshPublicKey::from_blob(k.blob()).expect("blob of a parsed line").blob(), k.blob());
    }
});
