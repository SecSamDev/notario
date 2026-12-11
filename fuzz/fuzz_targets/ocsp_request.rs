//! OCSP requests from anyone who can reach `/ocsp`: parsing must not panic, and anything that
//! parses is bounded and can be answered with a response that decodes as an OCSPResponse.
#![no_main]

use libfuzzer_sys::fuzz_target;
use notario_core::ca::{CaUrls, CertificateAuthority, Subject, create_root};
use notario_core::ocsp::{MAX_CERTS, Responder, Status, parse_request};
use notario_core::{KeyAlgorithm, PublicKeyData};
use std::sync::OnceLock;

fn responder() -> &'static Responder {
    static R: OnceLock<Responder> = OnceLock::new();
    R.get_or_init(|| {
        let (root_key, root) = create_root(&Subject::cn("Fuzz Root"), KeyAlgorithm::EcdsaP256, None).unwrap();
        let ca = CertificateAuthority::new(&root.pem, root_key).unwrap();
        let key = KeyAlgorithm::EcdsaP256.generate().unwrap();
        let cert = ca
            .issue_ocsp_signing(&Subject::cn("Fuzz OCSP"), &key.subject_public_key_info(), 30, &CaUrls::default())
            .unwrap();
        Responder::new(key.into(), &cert.der, &root.der).unwrap()
    })
}

fuzz_target!(|data: &[u8]| {
    let Ok(req) = parse_request(data) else { return };
    assert!(!req.certs.is_empty() && req.certs.len() <= MAX_CERTS);
    let r = responder();
    let statuses: Vec<Status> = req
        .certs
        .iter()
        .map(|id| {
            let _ = id.serial_hex();
            if r.is_ours(id) { Status::Good } else { Status::Unknown }
        })
        .collect();
    let resp = r.respond(&req, &statuses, time::OffsetDateTime::now_utc(), time::Duration::hours(4)).expect("answers");
    assert_eq!(resp[0], 0x30, "an OCSPResponse is a SEQUENCE");
});
