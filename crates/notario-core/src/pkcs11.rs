//! Signing keys on a PKCS#11 token.
//!
//! Tested with SoftHSM2. The same module interface serves a YubiKey (`libykcs11`), a TPM
//! (`libtpm2_pkcs11`) and most HSMs. Hashing happens here and the token only does the raw
//! ECDSA or RSA PKCS#1 v1.5 operation (`CKM_ECDSA`, `CKM_RSA_PKCS`), which every token supports.
//!
//! Keys are found by label. A key created here is generated on the token, sensitive and
//! non-extractable, so not even the server can read it back.

use crate::der::{seq, tlv};
use crate::{Error, KeyAlgorithm, Result};
use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::error::{Error as CkError, RvError};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::slot::Slot;
use cryptoki::types::{AuthPin, Ulong};
use rand::RngCore;
use rcgen::{PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384, PKCS_RSA_SHA256, SignatureAlgorithm};
use sha2::{Digest, Sha256, Sha384};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

/// DER of the named-curve OIDs, as found in `CKA_EC_PARAMS`.
const P256_PARAMS: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const P384_PARAMS: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
/// DigestInfo prefix for SHA-256 (RFC 8017, section 9.2, note 1).
const SHA256_DIGEST_INFO: &[u8] =
    &[0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20];
/// DigestInfo prefix for SHA-384.
const SHA384_DIGEST_INFO: &[u8] =
    &[0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30];

/// Where a key lives on a token.
#[derive(Debug, Clone)]
pub struct Pkcs11Config {
    /// Path of the PKCS#11 module, e.g. `/usr/lib/softhsm/libsofthsm2.so`.
    pub module: PathBuf,
    /// Label of the token (`softhsm2-util --show-slots`, `pkcs11-tool -L`).
    pub token_label: String,
    /// Label of the key pair on the token.
    pub key_label: String,
    /// User PIN.
    pub pin: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    P256,
    P384,
    Rsa,
}

impl Kind {
    fn algorithm(self) -> &'static SignatureAlgorithm {
        match self {
            Kind::P256 => &PKCS_ECDSA_P256_SHA256,
            Kind::P384 => &PKCS_ECDSA_P384_SHA384,
            Kind::Rsa => &PKCS_RSA_SHA256,
        }
    }
}

/// A key pair on a PKCS#11 token.
pub struct Pkcs11Key {
    ctx: Pkcs11,
    cfg: Pkcs11Config,
    kind: Kind,
    /// What rcgen calls the public key bytes: the EC point, or the RSAPublicKey DER.
    public: Vec<u8>,
    /// An open, logged-in session and the private key handle. Reopened after any error.
    session: Mutex<Option<(Session, ObjectHandle)>>,
    last_error: Mutex<Option<String>>,
}

impl std::fmt::Debug for Pkcs11Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pkcs11Key")
            .field("module", &self.cfg.module)
            .field("token", &self.cfg.token_label)
            .field("key", &self.cfg.key_label)
            .field("kind", &self.kind)
            .finish()
    }
}

fn ck(what: &str, e: CkError) -> Error {
    Error::Hsm(format!("{what}: {e}"))
}

/// One context per module for the whole process: the intermediate and the SSH CA keys often
/// share a token, and a module should be loaded and initialised once.
fn context(module: &std::path::Path) -> Result<Pkcs11> {
    static CONTEXTS: OnceLock<Mutex<HashMap<PathBuf, Pkcs11>>> = OnceLock::new();
    let mut map = CONTEXTS.get_or_init(Default::default).lock().unwrap_or_else(|p| p.into_inner());
    if let Some(ctx) = map.get(module) {
        return Ok(ctx.clone());
    }
    let ctx = Pkcs11::new(module).map_err(|e| ck(&format!("loading PKCS#11 module {}", module.display()), e))?;
    match ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)) {
        Ok(()) | Err(CkError::Pkcs11(RvError::CryptokiAlreadyInitialized, _)) => {
            map.insert(module.to_path_buf(), ctx.clone());
            Ok(ctx)
        }
        Err(e) => Err(ck("initialising the PKCS#11 module", e)),
    }
}

fn find_slot(ctx: &Pkcs11, label: &str) -> Result<Slot> {
    let slots = ctx.get_slots_with_token().map_err(|e| ck("listing PKCS#11 slots", e))?;
    let mut seen = Vec::new();
    for slot in slots {
        let info = ctx.get_token_info(slot).map_err(|e| ck("reading token info", e))?;
        let l = info.label().trim_end().to_string();
        if l == label {
            return Ok(slot);
        }
        seen.push(l);
    }
    Err(Error::Hsm(format!("no PKCS#11 token labelled '{label}' (found: {})", seen.join(", "))))
}

fn login(session: &Session, pin: &str) -> Result<()> {
    match session.login(UserType::User, Some(&AuthPin::from(pin.to_string()))) {
        Ok(()) | Err(CkError::Pkcs11(RvError::UserAlreadyLoggedIn, _)) => Ok(()),
        Err(CkError::Pkcs11(RvError::PinIncorrect, _)) => Err(Error::Hsm("wrong PKCS#11 PIN".into())),
        Err(e) => Err(ck("PKCS#11 login", e)),
    }
}

fn find_one(session: &Session, class: ObjectClass, label: &str) -> Result<Option<ObjectHandle>> {
    let found = session
        .find_objects(&[Attribute::Class(class), Attribute::Label(label.as_bytes().to_vec())])
        .map_err(|e| ck("searching the token", e))?;
    match found.len() {
        0 => Ok(None),
        1 => Ok(Some(found[0])),
        n => Err(Error::Hsm(format!("{n} objects labelled '{label}' on the token; labels must be unique"))),
    }
}

/// Read the public half of a key pair and work out its kind.
fn read_public(session: &Session, handle: ObjectHandle) -> Result<(Kind, Vec<u8>)> {
    let attrs = session
        .get_attributes(
            handle,
            &[
                AttributeType::KeyType,
                AttributeType::EcParams,
                AttributeType::EcPoint,
                AttributeType::Modulus,
                AttributeType::PublicExponent,
            ],
        )
        .map_err(|e| ck("reading the public key", e))?;
    let (mut key_type, mut params, mut point, mut modulus, mut exponent) = (None, None, None, None, None);
    for a in attrs {
        match a {
            Attribute::KeyType(t) => key_type = Some(t),
            Attribute::EcParams(v) => params = Some(v),
            Attribute::EcPoint(v) => point = Some(v),
            Attribute::Modulus(v) => modulus = Some(v),
            Attribute::PublicExponent(v) => exponent = Some(v),
            _ => {}
        }
    }
    match key_type {
        Some(t) if t == KeyType::EC => {
            let params = params.ok_or_else(|| Error::Hsm("EC key without CKA_EC_PARAMS".into()))?;
            let kind = match params.as_slice() {
                P256_PARAMS => Kind::P256,
                P384_PARAMS => Kind::P384,
                _ => return Err(Error::Hsm("unsupported curve on the token (use P-256 or P-384)".into())),
            };
            let point = ec_point(&point.ok_or_else(|| Error::Hsm("EC key without CKA_EC_POINT".into()))?, kind)?;
            Ok((kind, point))
        }
        Some(t) if t == KeyType::RSA => {
            let n = modulus.ok_or_else(|| Error::Hsm("RSA key without a modulus".into()))?;
            let e = exponent.ok_or_else(|| Error::Hsm("RSA key without a public exponent".into()))?;
            if n.len() < 256 {
                return Err(Error::Hsm("RSA keys on the token must be at least 2048 bits".into()));
            }
            Ok((Kind::Rsa, seq(&[der_uint(&n), der_uint(&e)])))
        }
        _ => Err(Error::Hsm("the token key is neither EC nor RSA".into())),
    }
}

/// `CKA_EC_POINT` is a DER OCTET STRING holding the uncompressed point, but some modules
/// return the bare point.
fn ec_point(raw: &[u8], kind: Kind) -> Result<Vec<u8>> {
    let size = if kind == Kind::P256 { 65 } else { 97 };
    if raw.len() == size && raw[0] == 0x04 {
        return Ok(raw.to_vec());
    }
    let inner = match raw {
        [0x04, l, rest @ ..] if (*l as usize) == rest.len() => rest,
        [0x04, 0x81, l, rest @ ..] if (*l as usize) == rest.len() => rest,
        _ => return Err(Error::Hsm("cannot decode CKA_EC_POINT".into())),
    };
    if inner.len() != size || inner[0] != 0x04 {
        return Err(Error::Hsm("CKA_EC_POINT is not an uncompressed point of the right size".into()));
    }
    Ok(inner.to_vec())
}

/// DER INTEGER from unsigned big-endian bytes.
fn der_uint(b: &[u8]) -> Vec<u8> {
    let first = b.iter().position(|x| *x != 0).unwrap_or(b.len().saturating_sub(1));
    let b = &b[first.min(b.len())..];
    let mut v = Vec::with_capacity(b.len() + 1);
    if b.is_empty() || b[0] & 0x80 != 0 {
        v.push(0);
    }
    v.extend_from_slice(b);
    tlv(0x02, &v)
}

/// PKCS#11 returns ECDSA signatures as `r || s`; X.509 wants a DER `ECDSA-Sig-Value`.
fn ecdsa_raw_to_der(raw: &[u8], kind: Kind) -> Result<Vec<u8>> {
    let half = if kind == Kind::P256 { 32 } else { 48 };
    if raw.len() != 2 * half {
        return Err(Error::Hsm(format!("unexpected ECDSA signature length {}", raw.len())));
    }
    Ok(seq(&[der_uint(&raw[..half]), der_uint(&raw[half..])]))
}

impl Pkcs11Key {
    /// Open an existing key pair on a token.
    pub fn open(cfg: &Pkcs11Config) -> Result<Self> {
        let ctx = context(&cfg.module)?;
        let slot = find_slot(&ctx, &cfg.token_label)?;
        let session = ctx.open_ro_session(slot).map_err(|e| ck("opening a PKCS#11 session", e))?;
        login(&session, &cfg.pin)?;
        let private = find_one(&session, ObjectClass::PRIVATE_KEY, &cfg.key_label)?
            .ok_or_else(|| Error::Hsm(format!("no private key labelled '{}' on the token", cfg.key_label)))?;
        let public = find_one(&session, ObjectClass::PUBLIC_KEY, &cfg.key_label)?.ok_or_else(|| {
            Error::Hsm(format!(
                "no public key labelled '{}' on the token (it is needed to build certificates)",
                cfg.key_label
            ))
        })?;
        let (kind, public) = read_public(&session, public)?;
        Ok(Pkcs11Key {
            ctx,
            cfg: cfg.clone(),
            kind,
            public,
            session: Mutex::new(Some((session, private))),
            last_error: Mutex::new(None),
        })
    }

    /// Generate a new key pair on the token. Refuses when the label is taken.
    pub fn generate(cfg: &Pkcs11Config, alg: KeyAlgorithm) -> Result<Self> {
        let ctx = context(&cfg.module)?;
        let slot = find_slot(&ctx, &cfg.token_label)?;
        let session = ctx.open_rw_session(slot).map_err(|e| ck("opening a PKCS#11 session", e))?;
        login(&session, &cfg.pin)?;
        if find_one(&session, ObjectClass::PRIVATE_KEY, &cfg.key_label)?.is_some()
            || find_one(&session, ObjectClass::PUBLIC_KEY, &cfg.key_label)?.is_some()
        {
            return Err(Error::Hsm(format!("the token already has a key labelled '{}'", cfg.key_label)));
        }
        let mut id = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut id);
        let label = cfg.key_label.as_bytes().to_vec();
        let (mechanism, mut public_tpl) = match alg {
            KeyAlgorithm::EcdsaP256 => (Mechanism::EccKeyPairGen, vec![Attribute::EcParams(P256_PARAMS.to_vec())]),
            KeyAlgorithm::EcdsaP384 => (Mechanism::EccKeyPairGen, vec![Attribute::EcParams(P384_PARAMS.to_vec())]),
            a => {
                let bits = match a {
                    KeyAlgorithm::Rsa2048 => 2048,
                    KeyAlgorithm::Rsa3072 => 3072,
                    _ => 4096,
                };
                (
                    Mechanism::RsaPkcsKeyPairGen,
                    vec![Attribute::ModulusBits(Ulong::new(bits)), Attribute::PublicExponent(vec![0x01, 0x00, 0x01])],
                )
            }
        };
        public_tpl.extend([
            Attribute::Token(true),
            Attribute::Private(false),
            Attribute::Verify(true),
            Attribute::Label(label.clone()),
            Attribute::Id(id.to_vec()),
        ]);
        let private_tpl = [
            Attribute::Token(true),
            Attribute::Private(true),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
            Attribute::Sign(true),
            Attribute::Label(label),
            Attribute::Id(id.to_vec()),
        ];
        let (public, private) = session
            .generate_key_pair(&mechanism, &public_tpl, &private_tpl)
            .map_err(|e| ck("generating the key pair on the token", e))?;
        let (kind, public) = read_public(&session, public)?;
        Ok(Pkcs11Key {
            ctx,
            cfg: cfg.clone(),
            kind,
            public,
            session: Mutex::new(Some((session, private))),
            last_error: Mutex::new(None),
        })
    }

    pub fn der_bytes(&self) -> &[u8] {
        &self.public
    }

    pub fn algorithm(&self) -> &'static SignatureAlgorithm {
        self.kind.algorithm()
    }

    /// Token and key label, for `status`.
    pub fn describe(&self) -> String {
        format!("token '{}', key '{}'", self.cfg.token_label, self.cfg.key_label)
    }

    fn reopen(&self) -> Result<(Session, ObjectHandle)> {
        // Look the token up again: a replugged token can come back in another slot.
        let slot = find_slot(&self.ctx, &self.cfg.token_label)?;
        let session = self.ctx.open_ro_session(slot).map_err(|e| ck("opening a PKCS#11 session", e))?;
        login(&session, &self.cfg.pin)?;
        let private = find_one(&session, ObjectClass::PRIVATE_KEY, &self.cfg.key_label)?
            .ok_or_else(|| Error::Hsm(format!("the private key '{}' is gone from the token", self.cfg.key_label)))?;
        Ok((session, private))
    }

    /// Hash `msg` and sign it on the token. Returns an X.509-ready signature.
    pub fn sign_message(&self, msg: &[u8]) -> Result<Vec<u8>> {
        match self.kind {
            Kind::P256 | Kind::Rsa => self.sign_digest(crate::signing::DigestAlg::Sha256, &Sha256::digest(msg)),
            Kind::P384 => self.sign_digest(crate::signing::DigestAlg::Sha384, &Sha384::digest(msg)),
        }
    }

    /// Sign a digest computed elsewhere. The caller has checked that `digest` has the
    /// algorithm's length and that an ECDSA curve matches it (see [`crate::CaKey::sign_digest`]).
    pub fn sign_digest(&self, alg: crate::signing::DigestAlg, digest: &[u8]) -> Result<Vec<u8>> {
        use crate::signing::DigestAlg;
        let (mechanism, input) = match (self.kind, alg) {
            (Kind::Rsa, DigestAlg::Sha256) => (Mechanism::RsaPkcs, [SHA256_DIGEST_INFO, digest].concat()),
            (Kind::Rsa, DigestAlg::Sha384) => (Mechanism::RsaPkcs, [SHA384_DIGEST_INFO, digest].concat()),
            _ => (Mechanism::Ecdsa, digest.to_vec()),
        };
        let mut guard = self.session.lock().unwrap_or_else(|p| p.into_inner());
        // One retry with a fresh session covers an unplugged-and-replugged token or a
        // module that dropped the login.
        let mut last = None;
        for _ in 0..2 {
            if guard.is_none() {
                match self.reopen() {
                    Ok(s) => *guard = Some(s),
                    Err(e) => {
                        last = Some(e);
                        continue;
                    }
                }
            }
            let (session, key) = guard.as_ref().expect("session just opened");
            match session.sign(&mechanism, *key, &input) {
                Ok(sig) => {
                    return match self.kind {
                        Kind::Rsa => Ok(sig),
                        k => ecdsa_raw_to_der(&sig, k),
                    };
                }
                Err(e) => {
                    last = Some(ck("signing on the token", e));
                    *guard = None;
                }
            }
        }
        Err(last.unwrap_or_else(|| Error::Hsm("signing on the token failed".into())))
    }

    pub(crate) fn set_last_error(&self, e: String) {
        *self.last_error.lock().unwrap_or_else(|p| p.into_inner()) = Some(e);
    }

    pub(crate) fn take_last_error(&self) -> Option<String> {
        self.last_error.lock().unwrap_or_else(|p| p.into_inner()).take()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::PublicKeyData;

    #[test]
    fn ecdsa_signature_conversion() {
        let mut raw = vec![0u8; 64];
        raw[0] = 0x80; // r needs a leading zero
        raw[32] = 0x00; // s has leading zeros to strip
        raw[33] = 0x01;
        let der = ecdsa_raw_to_der(&raw, Kind::P256).unwrap();
        assert_eq!(der[0], 0x30);
        assert_eq!(&der[2..5], &[0x02, 33, 0x00]);
        assert!(ecdsa_raw_to_der(&raw[..63], Kind::P256).is_err());
    }

    #[test]
    fn ec_point_forms() {
        let mut point = vec![0x04];
        point.extend([7u8; 64]);
        assert_eq!(ec_point(&point, Kind::P256).unwrap(), point);
        let wrapped = tlv(0x04, &point);
        assert_eq!(ec_point(&wrapped, Kind::P256).unwrap(), point);
        let mut p384 = vec![0x04];
        p384.extend([9u8; 96]);
        assert_eq!(ec_point(&tlv(0x04, &p384), Kind::P384).unwrap(), p384);
        assert!(ec_point(&[0x04, 0x02, 0x04, 0x00], Kind::P256).is_err());
    }

    #[test]
    fn unsigned_integers() {
        assert_eq!(der_uint(&[0x01, 0x00, 0x01]), vec![0x02, 0x03, 0x01, 0x00, 0x01]);
        assert_eq!(der_uint(&[0x00, 0x00, 0x80]), vec![0x02, 0x02, 0x00, 0x80]);
        assert_eq!(der_uint(&[0x00]), vec![0x02, 0x01, 0x00]);
    }

    /// Runs only when SoftHSM2 is set up, e.g. by `scripts/e2e.sh`:
    /// `NOTARIO_TEST_PKCS11_MODULE`, `..._TOKEN`, `..._PIN`.
    #[test]
    fn softhsm_roundtrip() {
        let (Ok(module), Ok(token), Ok(pin)) = (
            std::env::var("NOTARIO_TEST_PKCS11_MODULE"),
            std::env::var("NOTARIO_TEST_PKCS11_TOKEN"),
            std::env::var("NOTARIO_TEST_PKCS11_PIN"),
        ) else {
            eprintln!("SKIP: NOTARIO_TEST_PKCS11_* not set");
            return;
        };
        for (alg, verify) in [
            (
                KeyAlgorithm::EcdsaP256,
                &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1 as &dyn aws_lc_rs::signature::VerificationAlgorithm,
            ),
            (KeyAlgorithm::EcdsaP384, &aws_lc_rs::signature::ECDSA_P384_SHA384_ASN1),
            (KeyAlgorithm::Rsa2048, &aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA256),
        ] {
            let mut id = [0u8; 6];
            rand::rngs::OsRng.fill_bytes(&mut id);
            let cfg = Pkcs11Config {
                module: module.clone().into(),
                token_label: token.clone(),
                key_label: format!("unit-{alg}-{}", hex::encode(id)),
                pin: pin.clone(),
            };
            let key = Pkcs11Key::generate(&cfg, alg).unwrap();
            assert!(Pkcs11Key::generate(&cfg, alg).is_err(), "duplicate label accepted");
            let sig = key.sign_message(b"notario").unwrap();
            aws_lc_rs::signature::UnparsedPublicKey::new(verify, key.der_bytes()).verify(b"notario", &sig).unwrap();
            let reopened = Pkcs11Key::open(&cfg).unwrap();
            assert_eq!(reopened.der_bytes(), key.der_bytes());
            // A lost session (token replugged, module dropped the login) is reopened.
            *reopened.session.lock().unwrap() = None;
            let sig = reopened.sign_message(b"again").unwrap();
            aws_lc_rs::signature::UnparsedPublicKey::new(verify, key.der_bytes()).verify(b"again", &sig).unwrap();
            // Keys share the module's context: dropping one leaves the other working.
            drop(key);
            let sig = reopened.sign_message(b"after drop").unwrap();
            aws_lc_rs::signature::UnparsedPublicKey::new(verify, reopened.der_bytes())
                .verify(b"after drop", &sig)
                .unwrap();
            // A digest computed elsewhere (code signing) gives a signature over the message.
            let ca = crate::CaKey::Pkcs11(reopened);
            let (dalg, d) = match alg {
                KeyAlgorithm::EcdsaP384 => (crate::DigestAlg::Sha384, Sha384::digest(b"digest").to_vec()),
                _ => (crate::DigestAlg::Sha256, Sha256::digest(b"digest").to_vec()),
            };
            let sig = ca.sign_digest(dalg, &d).unwrap();
            aws_lc_rs::signature::UnparsedPublicKey::new(verify, ca.der_bytes()).verify(b"digest", &sig).unwrap();
            if alg == KeyAlgorithm::Rsa2048 {
                let sig = ca.sign_digest(crate::DigestAlg::Sha384, &Sha384::digest(b"digest")).unwrap();
                aws_lc_rs::signature::UnparsedPublicKey::new(
                    &aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA384,
                    ca.der_bytes(),
                )
                .verify(b"digest", &sig)
                .unwrap();
            }
            let crate::CaKey::Pkcs11(reopened) = ca else { unreachable!() };
            if alg == KeyAlgorithm::EcdsaP256 {
                ssh_certificate_from_token(reopened);
            }
        }
    }

    /// An SSH CA on the token signs a certificate that ssh-keygen accepts.
    fn ssh_certificate_from_token(key: Pkcs11Key) {
        use crate::ssh::cert::tests::{request, scratch, ssh_keygen};
        use crate::ssh::pubkey::tests::ED25519;
        let ca = crate::ssh::SshCaKey::new(crate::CaKey::Pkcs11(key)).unwrap();
        assert_eq!(ca.type_name(), "ecdsa-sha2-nistp256");
        let cert = crate::ssh::cert::sign(&request(ED25519, 77), &ca).unwrap();
        let Some(keygen) = ssh_keygen() else { return };
        let dir = scratch("token");
        let path = dir.join("t-cert.pub");
        std::fs::write(&path, cert.to_line("t")).unwrap();
        let out = std::process::Command::new(keygen).arg("-L").arg("-f").arg(&path).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success() && text.contains(&ca.fingerprint()), "{text}");
        let _ = std::fs::remove_dir_all(dir);
    }
}
