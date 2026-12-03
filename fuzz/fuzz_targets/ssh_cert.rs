//! Certificate requests built from fuzzed principals, key ids and options: signing either
//! refuses the request or produces a certificate; it never panics.
#![no_main]

use libfuzzer_sys::fuzz_target;
use notario_core::ssh::{CertKind, CertRequest, SshCaKey, SshPublicKey, cert, generate_ed25519};
use std::sync::OnceLock;

const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIL59ILn27m056bpaaU7q8nAoGpW0EI4KBn+RNTfY8qQf";

fn ca() -> &'static SshCaKey {
    static CA: OnceLock<SshCaKey> = OnceLock::new();
    CA.get_or_init(|| SshCaKey::new(generate_ed25519().unwrap().into()).unwrap())
}

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let mut parts = text.split('\u{1f}');
    let mut next = || parts.next().unwrap_or_default().to_string();
    let key_id = next();
    let principals: Vec<String> = next().split('\u{1e}').map(str::to_string).collect();
    let option = (next(), next());
    let extensions: Vec<String> = next().split('\u{1e}').filter(|s| !s.is_empty()).map(str::to_string).collect();
    let serial = data.first().map_or(1, |b| u64::from(*b));
    let req = CertRequest {
        key: SshPublicKey::parse_line(KEY).unwrap(),
        serial,
        kind: if serial % 2 == 0 { CertKind::User } else { CertKind::Host },
        key_id,
        principals,
        valid_after: 1,
        valid_before: 2 + serial,
        critical_options: if option.0.is_empty() { vec![] } else { vec![option] },
        extensions,
    };
    if let Ok(c) = cert::sign(&req, ca()) {
        assert!(c.blob.len() > 100);
    }
});
