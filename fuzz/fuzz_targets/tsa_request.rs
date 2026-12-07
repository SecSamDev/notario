//! Timestamp requests from anyone who can reach `/tsa`: parsing must not panic, what parses must
//! re-encode to the same bytes (strict DER), and answering any input must give a DER response.
#![no_main]

use libfuzzer_sys::fuzz_target;
use notario_core::ca::{CaUrls, CertificateAuthority, Subject, create_root};
use notario_core::tsa::{DEFAULT_POLICY, Outcome, Tsa, parse_request};
use notario_core::{KeyAlgorithm, PublicKeyData};
use std::sync::OnceLock;

fn tsa() -> &'static Tsa {
    static TSA: OnceLock<Tsa> = OnceLock::new();
    TSA.get_or_init(|| {
        let (root_key, root) = create_root(&Subject::cn("Fuzz Root"), KeyAlgorithm::EcdsaP256, None).unwrap();
        let ca = CertificateAuthority::new(&root.pem, root_key).unwrap();
        let key = KeyAlgorithm::EcdsaP256.generate().unwrap();
        let cert =
            ca.issue_timestamping(&Subject::cn("Fuzz TSA"), &key.subject_public_key_info(), 30, &CaUrls::default()).unwrap();
        Tsa::new(key.into(), &cert.der, &[root.der], DEFAULT_POLICY).unwrap()
    })
}

fuzz_target!(|data: &[u8]| {
    if let Ok(req) = parse_request(data) {
        use der::Encode;
        assert_eq!(req.to_der().expect("a parsed request encodes"), data);
    }
    let (resp, outcome) = tsa().respond(data, time::OffsetDateTime::now_utc());
    assert!(!resp.is_empty());
    if matches!(outcome, Outcome::Granted { .. }) {
        assert!(parse_request(data).is_ok(), "granted a request that does not parse");
    }
});
