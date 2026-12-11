use notario_core::ca::{create_ca_csr, create_root};
use notario_core::csr::parse_csr;
use notario_core::names::parse_sans;
use notario_core::*;
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};

struct Pki {
    root: Issued,
    int: CertificateAuthority,
}

fn pki() -> Pki {
    let (root_key, root) = create_root(&Subject::cn("Test Root CA"), KeyAlgorithm::EcdsaP384, None).unwrap();
    let root_ca = CertificateAuthority::new(&root.pem, root_key).unwrap();
    let int_key = notario_core::CaKey::from(KeyAlgorithm::EcdsaP384.generate().unwrap());
    let csr = create_ca_csr(&Subject::cn("Test Intermediate CA"), &int_key).unwrap();
    let parsed = parse_csr(csr.as_bytes()).unwrap();
    assert!(parsed.requests_ca);
    let int = root_ca.sign_intermediate(&parsed, &IntermediateOptions::default()).unwrap();
    inspect::verify_signed_by(&int.der, &root.der).unwrap();
    let int = CertificateAuthority::new(&int.pem, int_key).unwrap();
    Pki { root, int }
}

fn urls() -> CaUrls {
    CaUrls {
        issuer_cert_url: Some("http://ca.lan/ca/intermediate.crt".into()),
        crl_url: Some("http://ca.lan/crl/intermediate.crl".into()),
        ocsp_url: None,
    }
}

fn verify_server(p: &Pki, leaf_der: &[u8], name: &str) -> std::result::Result<(), webpki::Error> {
    let root_der = CertificateDer::from(p.root.der.clone());
    let anchor = webpki::anchor_from_trusted_cert(&root_der).unwrap();
    let leaf = CertificateDer::from(leaf_der.to_vec());
    let ee = webpki::EndEntityCert::try_from(&leaf).unwrap();
    let int = CertificateDer::from(p.int.cert_der().to_vec());
    ee.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        &[anchor],
        &[int],
        UnixTime::now(),
        webpki::KeyUsage::server_auth(),
        None,
        None,
    )?;
    ee.verify_is_valid_for_subject_name(&ServerName::try_from(name.to_string()).unwrap())
}

#[test]
fn tls_server_ecdsa_and_rsa_chain_to_root() {
    let p = pki();
    for alg in [KeyAlgorithm::EcdsaP256, KeyAlgorithm::Rsa2048] {
        let key = alg.generate().unwrap();
        let req = LeafRequest {
            profile: Profile::TlsServer,
            subject: Subject::cn("wiki.lan"),
            sans: parse_sans(["10.0.0.5", "wiki.internal"]).unwrap(),
            days: 365,
            client_auth: false,
        };
        let leaf = p.int.issue_leaf_with_key(&req, &key, &urls()).unwrap();
        assert_eq!(leaf.info.sans, vec!["wiki.lan", "10.0.0.5", "wiki.internal"]);
        assert_eq!(leaf.info.ext_key_usage, vec!["serverAuth"]);
        verify_server(&p, &leaf.der, "wiki.lan").unwrap();
        verify_server(&p, &leaf.der, "10.0.0.5").unwrap();
        assert!(verify_server(&p, &leaf.der, "other.lan").is_err());
    }
}

#[test]
fn server_cert_requires_name() {
    let p = pki();
    let key = KeyAlgorithm::EcdsaP256.generate().unwrap();
    let req = LeafRequest {
        profile: Profile::TlsServer,
        subject: Subject::cn("My Service"),
        sans: vec![],
        days: 30,
        client_auth: false,
    };
    assert!(p.int.issue_leaf_with_key(&req, &key, &urls()).is_err());
    let req = LeafRequest { days: 5000, sans: parse_sans(["a.lan"]).unwrap(), ..req };
    assert!(p.int.issue_leaf_with_key(&req, &key, &urls()).is_err());
}

#[test]
fn code_signing_and_csr_flow() {
    let p = pki();
    let key = KeyAlgorithm::EcdsaP256.generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["ignored.lan".to_string()]).unwrap();
    params.distinguished_name.push(rcgen::DnType::CommonName, "Homelab Code Signing");
    let csr = params.serialize_request(&key).unwrap().pem().unwrap();
    let parsed = parse_csr(csr.as_bytes()).unwrap();
    assert_eq!(parsed.sans, vec![San::Dns("ignored.lan".into())]);
    let req = LeafRequest {
        profile: Profile::CodeSigning,
        subject: Subject {
            common_name: "Homelab Code Signing".into(),
            organization: Some("Homelab".into()),
            ..Default::default()
        },
        sans: vec![],
        days: 730,
        client_auth: false,
    };
    let cert = p.int.issue_leaf(&req, &parsed.spki_der, &urls()).unwrap();
    assert_eq!(cert.info.ext_key_usage, vec!["codeSigning"]);
    assert!(!cert.info.is_ca);
    inspect::verify_signed_by(&cert.der, p.int.cert_der()).unwrap();
}

#[test]
fn crl_contains_revoked_serial() {
    let p = pki();
    let now = time::OffsetDateTime::now_utc();
    let serial = hex::decode("4a0b0c").unwrap();
    let der = p
        .int
        .crl(
            &[RevokedEntry {
                serial: serial.clone(),
                revoked_at: now,
                reason: Some(RevocationReason::KeyCompromise),
                invalidity_date: None,
            }],
            7,
            now,
            now + time::Duration::days(7),
            &[],
        )
        .unwrap();
    use x509_parser::prelude::FromDer;
    let (_, crl) = x509_parser::revocation_list::CertificateRevocationList::from_der(&der).unwrap();
    let serials: Vec<_> = crl.iter_revoked_certificates().map(|r| r.raw_serial().to_vec()).collect();
    assert_eq!(serials, vec![serial]);
    let (_, intc) = x509_parser::certificate::X509Certificate::from_der(p.int.cert_der()).unwrap();
    crl.verify_signature(intc.public_key()).unwrap();
    assert!(
        !crl.extensions().iter().any(|e| matches!(
            e.parsed_extension(),
            x509_parser::extensions::ParsedExtension::IssuingDistributionPoint(_)
        )),
        "no IDP unless asked"
    );
}

#[test]
fn crl_issuing_distribution_point_and_invalidity_date() {
    use x509_parser::extensions::{DistributionPointName, GeneralName, ParsedExtension};
    use x509_parser::prelude::FromDer;
    let p = pki();
    let now = time::OffsetDateTime::from_unix_timestamp(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap();
    let compromised = now - time::Duration::days(3);
    let idp = vec!["http://ca.lan/crl/intermediate.crl".to_string(), "http://old.lan/crl/intermediate.crl".to_string()];
    let der = p
        .int
        .crl(
            &[RevokedEntry {
                serial: vec![0x51, 0x02],
                revoked_at: now,
                reason: Some(RevocationReason::KeyCompromise),
                invalidity_date: Some(compromised),
            }],
            8,
            now,
            now + time::Duration::days(7),
            &idp,
        )
        .unwrap();
    let (_, crl) = x509_parser::revocation_list::CertificateRevocationList::from_der(&der).unwrap();
    let ext = crl
        .extensions()
        .iter()
        .find_map(|e| match e.parsed_extension() {
            ParsedExtension::IssuingDistributionPoint(i) => Some((e.critical, i.clone())),
            _ => None,
        })
        .expect("IDP present");
    assert!(ext.0, "IDP is critical");
    assert!(ext.1.only_contains_user_certs);
    assert!(!ext.1.only_contains_ca_certs);
    let Some(DistributionPointName::FullName(names)) = &ext.1.distribution_point else { panic!("full name") };
    let uris: Vec<String> =
        names.iter().filter_map(|n| if let GeneralName::URI(u) = n { Some(u.to_string()) } else { None }).collect();
    assert_eq!(uris, idp);
    let entry = crl.iter_revoked_certificates().next().unwrap();
    let inv = entry
        .extensions()
        .iter()
        .find_map(|e| match e.parsed_extension() {
            ParsedExtension::InvalidityDate(t) => Some(t.timestamp()),
            _ => None,
        })
        .expect("invalidityDate present");
    assert_eq!(inv, compromised.unix_timestamp());
}

#[test]
fn crl_distribution_points_are_read_back() {
    let p = pki();
    let key = KeyAlgorithm::EcdsaP256.generate().unwrap();
    let req = LeafRequest {
        profile: Profile::TlsServer,
        subject: Subject::cn("cdp.lan"),
        sans: parse_sans(["cdp.lan"]).unwrap(),
        days: 30,
        client_auth: false,
    };
    let cert = p.int.issue_leaf_with_key(&req, &key, &urls()).unwrap();
    let cdp = inspect::crl_distribution_points(&cert.der).unwrap();
    assert_eq!(cdp, vec![urls().crl_url.unwrap()]);
}

#[test]
fn pkcs12_roundtrip() {
    let p = pki();
    let key = KeyAlgorithm::EcdsaP256.generate().unwrap();
    let req = LeafRequest {
        profile: Profile::TlsClient,
        subject: Subject::cn("laptop"),
        sans: vec![],
        days: 30,
        client_auth: false,
    };
    let leaf = p.int.issue_leaf_with_key(&req, &key, &urls()).unwrap();
    for legacy in [false, true] {
        let pfx = export::pkcs12(
            key.serialized_der(),
            &[leaf.der.clone(), p.int.cert_der().to_vec(), p.root.der.clone()],
            "s3cret",
            "laptop",
            legacy,
        )
        .unwrap();
        let ks =
            p12_keystore::KeyStore::from_pkcs12(&pfx, "s3cret", p12_keystore::Pkcs12ImportPolicy::Relaxed).unwrap();
        let (_, chain) = ks.private_key_chain().unwrap();
        assert_eq!(chain.certs().len(), 3);
        assert_eq!(chain.key().as_der(), key.serialized_der());
    }
}

#[test]
fn encrypted_key_roundtrip() {
    let key = KeyAlgorithm::EcdsaP384.generate().unwrap();
    let enc = keys::encrypt_pem(&key, "correct horse").unwrap();
    assert!(keys::is_encrypted_pem(&enc));
    assert!(keys::decrypt_pem(&enc, "wrong").is_err());
    let back = keys::decrypt_pem(&enc, "correct horse").unwrap();
    assert_eq!(back.serialized_der(), key.serialized_der());
}
