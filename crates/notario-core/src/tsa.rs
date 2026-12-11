//! An RFC 3161 timestamp authority: parse a `TimeStampReq`, answer with a `TimeStampResp`.
//!
//! The token is a CMS `SignedData` (RFC 5652) around a DER `TSTInfo`, signed by the TSA key
//! through [`CaKey`], so the key can live in a sealed file or on a PKCS#11 token. Signed
//! attributes are contentType, messageDigest and signingCertificateV2 (RFC 5816), which
//! `openssl ts -verify` and Windows both look for.
//!
//! Requests come from anyone who can reach `/tsa`, so parsing is bounded: at most
//! [`MAX_REQUEST`] bytes, strict DER, and every field checked before anything is signed. A
//! request that fails a check gets a rejection response, never an error or a panic.

use crate::{CaKey, Error, Result};
use cms::cert::{CertificateChoices, IssuerAndSerialNumber};
use cms::content_info::{CmsVersion, ContentInfo};
use cms::signed_data::{
    CertificateSet, EncapsulatedContentInfo, SignedData, SignerIdentifier, SignerInfo, SignerInfos,
};
use der::asn1::{Any, BitString, GeneralizedTime, Int, Null, ObjectIdentifier, OctetString, SetOfVec};
use der::{Decode, Encode, Sequence};
use rand::RngCore;
use rcgen::{PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384, PKCS_RSA_SHA256, PublicKeyData};
use sha2::{Digest, Sha256, Sha384};
use time::OffsetDateTime;
use x509_cert::Certificate;
use x509_cert::attr::Attribute;
use x509_cert::ext::Extensions;
use x509_cert::ext::pkix::ExtendedKeyUsage;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::AlgorithmIdentifierOwned;

/// Largest request accepted. A real one is about 60 to 120 bytes (SHA-512, a 64-bit nonce, a
/// policy); anything near this limit is not a timestamp request.
pub const MAX_REQUEST: usize = 4096;
/// Largest nonce accepted, in bytes. OpenSSL sends 8, signtool 8 or 16.
pub const MAX_NONCE: usize = 64;
/// Content type of a request (RFC 3161, section 3.4).
pub const REQUEST_CONTENT_TYPE: &str = "application/timestamp-query";
/// Content type of a response.
pub const RESPONSE_CONTENT_TYPE: &str = "application/timestamp-reply";
/// Policy used when the configuration names none: under the IANA private enterprise number
/// reserved for documentation (32473, RFC 5612). Operators should set their own.
pub const DEFAULT_POLICY: &str = "1.3.6.1.4.1.32473.1";

const OID_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const OID_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
const OID_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");
const OID_ECDSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const OID_ECDSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
const OID_SHA256_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
const OID_SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
const OID_CT_TST_INFO: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");
const OID_CONTENT_TYPE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
const OID_MESSAGE_DIGEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
const OID_SIGNING_CERT_V2: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.47");
const OID_KP_TIME_STAMPING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.8");

/// ```text
/// MessageImprint ::= SEQUENCE {
///      hashAlgorithm                AlgorithmIdentifier,
///      hashedMessage                OCTET STRING  }
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct MessageImprint {
    pub hash_algorithm: AlgorithmIdentifierOwned,
    pub hashed_message: OctetString,
}

/// ```text
/// TimeStampReq ::= SEQUENCE  {
///    version                      INTEGER  { v1(1) },
///    messageImprint               MessageImprint,
///    reqPolicy             TSAPolicyId              OPTIONAL,
///    nonce                 INTEGER                  OPTIONAL,
///    certReq               BOOLEAN                  DEFAULT FALSE,
///    extensions            [0] IMPLICIT Extensions  OPTIONAL  }
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct TimeStampReq {
    pub version: u8,
    pub message_imprint: MessageImprint,
    #[asn1(optional = "true")]
    pub req_policy: Option<ObjectIdentifier>,
    #[asn1(optional = "true")]
    pub nonce: Option<Int>,
    #[asn1(default = "Default::default")]
    pub cert_req: bool,
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT", optional = "true")]
    pub extensions: Option<Extensions>,
}

/// ```text
/// Accuracy ::= SEQUENCE {
///          seconds        INTEGER              OPTIONAL,
///          millis     [0] INTEGER  (1..999)    OPTIONAL,
///          micros     [1] INTEGER  (1..999)    OPTIONAL  }
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct Accuracy {
    #[asn1(optional = "true")]
    pub seconds: Option<u32>,
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT", optional = "true")]
    pub millis: Option<u16>,
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    pub micros: Option<u16>,
}

/// ```text
/// TSTInfo ::= SEQUENCE  {
///     version                      INTEGER  { v1(1) },
///     policy                       TSAPolicyId,
///     messageImprint               MessageImprint,
///     serialNumber                 INTEGER,
///     genTime                      GeneralizedTime,
///     accuracy                     Accuracy                 OPTIONAL,
///     ordering                     BOOLEAN             DEFAULT FALSE,
///     nonce                        INTEGER                  OPTIONAL,
///     tsa                          [0] GeneralName          OPTIONAL,
///     extensions                   [1] IMPLICIT Extensions  OPTIONAL  }
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct TstInfo {
    pub version: u8,
    pub policy: ObjectIdentifier,
    pub message_imprint: MessageImprint,
    pub serial_number: Int,
    pub gen_time: GeneralizedTime,
    #[asn1(optional = "true")]
    pub accuracy: Option<Accuracy>,
    #[asn1(default = "Default::default")]
    pub ordering: bool,
    #[asn1(optional = "true")]
    pub nonce: Option<Int>,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    pub tsa: Option<GeneralName>,
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    pub extensions: Option<Extensions>,
}

/// ```text
/// PKIStatusInfo ::= SEQUENCE {
///     status        PKIStatus,
///     statusString  PKIFreeText     OPTIONAL,
///     failInfo      PKIFailureInfo  OPTIONAL  }
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct PkiStatusInfo {
    status: u8,
    #[asn1(optional = "true")]
    status_string: Option<Vec<String>>,
    #[asn1(optional = "true")]
    fail_info: Option<BitString>,
}

/// ```text
/// TimeStampResp ::= SEQUENCE  {
///      status                  PKIStatusInfo,
///      timeStampToken          TimeStampToken     OPTIONAL  }
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct TimeStampResp {
    status: PkiStatusInfo,
    #[asn1(optional = "true")]
    time_stamp_token: Option<ContentInfo>,
}

/// ```text
/// IssuerSerial ::= SEQUENCE {
///     issuer                   GeneralNames,
///     serialNumber             CertificateSerialNumber }
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct IssuerSerial {
    issuer: Vec<GeneralName>,
    serial_number: SerialNumber,
}

/// ESSCertIDv2 with the default hash algorithm (SHA-256), which DER leaves out (RFC 5035):
///
/// ```text
/// ESSCertIDv2 ::= SEQUENCE {
///     hashAlgorithm           AlgorithmIdentifier DEFAULT {algorithm id-sha256},
///     certHash                Hash,
///     issuerSerial            IssuerSerial OPTIONAL }
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct EssCertIdV2 {
    cert_hash: OctetString,
    issuer_serial: IssuerSerial,
}

/// `SigningCertificateV2 ::= SEQUENCE { certs SEQUENCE OF ESSCertIDv2, policies … OPTIONAL }`
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct SigningCertificateV2 {
    certs: Vec<EssCertIdV2>,
}

/// Why a request was refused: the `PKIFailureInfo` bit (RFC 3161, section 2.4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// Unsupported hash algorithm, or a hash of the wrong length.
    BadAlg,
    /// A field the TSA can't accept (version, nonce size).
    BadRequest,
    /// Not a DER `TimeStampReq`, or too large.
    BadDataFormat,
    /// `reqPolicy` names another policy.
    UnacceptedPolicy,
    /// The request carries extensions; none are supported.
    UnacceptedExtension,
    /// Signing failed (for example, the token is gone).
    SystemFailure,
}

impl Failure {
    fn bit(self) -> usize {
        match self {
            Failure::BadAlg => 0,
            Failure::BadRequest => 2,
            Failure::BadDataFormat => 5,
            Failure::UnacceptedPolicy => 15,
            Failure::UnacceptedExtension => 16,
            Failure::SystemFailure => 25,
        }
    }

    /// Short name, for logs and metrics.
    pub fn as_str(self) -> &'static str {
        match self {
            Failure::BadAlg => "badAlg",
            Failure::BadRequest => "badRequest",
            Failure::BadDataFormat => "badDataFormat",
            Failure::UnacceptedPolicy => "unacceptedPolicy",
            Failure::UnacceptedExtension => "unacceptedExtension",
            Failure::SystemFailure => "systemFailure",
        }
    }

    /// DER named bit list: one bit set, trailing zero bits dropped.
    fn bit_string(self) -> BitString {
        let bit = self.bit();
        let mut bytes = vec![0u8; bit / 8 + 1];
        bytes[bit / 8] = 0x80 >> (bit % 8);
        BitString::new((7 - bit % 8) as u8, bytes).expect("unused bits below 8")
    }
}

/// A refused request: the failure and a message for the status string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub failure: Failure,
    pub message: String,
}

fn refuse(failure: Failure, message: impl Into<String>) -> Refusal {
    Refusal { failure, message: message.into() }
}

/// The hash algorithms a message imprint may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImprintAlg {
    Sha256,
    Sha384,
    Sha512,
}

impl ImprintAlg {
    fn from_oid(oid: &ObjectIdentifier) -> Option<Self> {
        match *oid {
            OID_SHA256 => Some(ImprintAlg::Sha256),
            OID_SHA384 => Some(ImprintAlg::Sha384),
            OID_SHA512 => Some(ImprintAlg::Sha512),
            _ => None,
        }
    }

    fn len(self) -> usize {
        match self {
            ImprintAlg::Sha256 => 32,
            ImprintAlg::Sha384 => 48,
            ImprintAlg::Sha512 => 64,
        }
    }
}

/// Check that `policy` is a dotted OID this TSA can put in its tokens (arcs below 2^32).
pub fn check_policy(policy: &str) -> Result<()> {
    ObjectIdentifier::new(policy).map(|_| ()).map_err(|e| Error::Policy(format!("'{policy}' is not an OID: {e}")))
}

/// Decode and check a request. Everything a client sends goes through here first.
pub fn parse_request(der: &[u8]) -> std::result::Result<TimeStampReq, Refusal> {
    if der.len() > MAX_REQUEST {
        return Err(refuse(Failure::BadDataFormat, format!("the request is larger than {MAX_REQUEST} bytes")));
    }
    let req = TimeStampReq::from_der(der)
        .map_err(|e| refuse(Failure::BadDataFormat, format!("not a DER TimeStampReq: {e}")))?;
    // The decoder tolerates a few non-DER forms (an explicit `certReq FALSE`, for one). DER
    // has one encoding per value, so anything that doesn't re-encode to the same bytes is out.
    if req.to_der().ok().as_deref() != Some(der) {
        return Err(refuse(Failure::BadDataFormat, "the request is not DER"));
    }
    if req.version != 1 {
        return Err(refuse(Failure::BadRequest, format!("unsupported version {}", req.version)));
    }
    let mi = &req.message_imprint;
    let alg = ImprintAlg::from_oid(&mi.hash_algorithm.oid)
        .ok_or_else(|| refuse(Failure::BadAlg, "the message imprint must use SHA-256, SHA-384 or SHA-512"))?;
    // Parameters are absent or NULL (RFC 5754, section 2).
    if let Some(p) = &mi.hash_algorithm.parameters
        && p.decode_as::<Null>().is_err()
    {
        return Err(refuse(Failure::BadAlg, "hash algorithm parameters must be absent or NULL"));
    }
    if mi.hashed_message.as_bytes().len() != alg.len() {
        return Err(refuse(Failure::BadAlg, format!("the hashed message must be {} bytes", alg.len())));
    }
    if let Some(n) = &req.nonce
        && n.as_bytes().len() > MAX_NONCE
    {
        return Err(refuse(Failure::BadRequest, format!("the nonce is longer than {MAX_NONCE} bytes")));
    }
    if req.extensions.as_ref().is_some_and(|e| !e.is_empty()) {
        return Err(refuse(Failure::UnacceptedExtension, "request extensions are not supported"));
    }
    Ok(req)
}

/// What [`Tsa::respond`] did, for logs and metrics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// A token was issued; its TSTInfo serial number in hex.
    Granted {
        serial: String,
    },
    Rejected(Refusal),
}

/// How a TSA or OCSP key signs: the digest and signature algorithms that go with it.
#[derive(Debug, Clone, Copy)]
pub(crate) enum KeyAlg {
    EcdsaP256,
    EcdsaP384,
    Rsa,
}

impl KeyAlg {
    /// The algorithm for `key`, or `None` for a key type these services don't sign with.
    pub(crate) fn of(key: &CaKey) -> Option<Self> {
        let alg = key.algorithm();
        if *alg == PKCS_ECDSA_P256_SHA256 {
            Some(KeyAlg::EcdsaP256)
        } else if *alg == PKCS_ECDSA_P384_SHA384 {
            Some(KeyAlg::EcdsaP384)
        } else if *alg == PKCS_RSA_SHA256 {
            Some(KeyAlg::Rsa)
        } else {
            None
        }
    }

    fn digest_oid(self) -> ObjectIdentifier {
        match self {
            KeyAlg::EcdsaP256 | KeyAlg::Rsa => OID_SHA256,
            KeyAlg::EcdsaP384 => OID_SHA384,
        }
    }

    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            KeyAlg::EcdsaP256 | KeyAlg::Rsa => Sha256::digest(data).to_vec(),
            KeyAlg::EcdsaP384 => Sha384::digest(data).to_vec(),
        }
    }

    pub(crate) fn signature_alg(self) -> AlgorithmIdentifierOwned {
        match self {
            KeyAlg::EcdsaP256 => AlgorithmIdentifierOwned { oid: OID_ECDSA_SHA256, parameters: None },
            KeyAlg::EcdsaP384 => AlgorithmIdentifierOwned { oid: OID_ECDSA_SHA384, parameters: None },
            KeyAlg::Rsa => AlgorithmIdentifierOwned { oid: OID_SHA256_RSA, parameters: Some(Any::from(Null)) },
        }
    }
}

/// A timestamp authority: its key, its certificate and the chain sent with `certReq`.
pub struct Tsa {
    key: CaKey,
    alg: KeyAlg,
    cert: Certificate,
    cert_der: Vec<u8>,
    /// Sent when the request sets `certReq`: the TSA certificate, then the intermediate.
    certs: Vec<Certificate>,
    policy: ObjectIdentifier,
    /// The signingCertificateV2 attribute value, the same for every token.
    signing_cert_attr: Any,
}

impl std::fmt::Debug for Tsa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tsa").field("policy", &self.policy.to_string()).field("backend", &self.key.backend()).finish()
    }
}

fn x509(e: impl std::fmt::Display) -> Error {
    Error::X509(e.to_string())
}

impl Tsa {
    /// `cert_der` must be a timestamping certificate for `key`; `chain` holds the certificates
    /// above it (the intermediate) to include in tokens. `policy` is a dotted OID.
    pub fn new(key: CaKey, cert_der: &[u8], chain: &[Vec<u8>], policy: &str) -> Result<Self> {
        let alg = KeyAlg::of(&key).ok_or_else(|| Error::Key("the TSA key must be ECDSA P-256, P-384 or RSA".into()))?;
        let policy = ObjectIdentifier::new(policy)
            .map_err(|e| Error::Policy(format!("TSA policy '{policy}' is not an OID: {e}")))?;
        let cert = Certificate::from_der(cert_der).map_err(x509)?;
        if crate::inspect::spki_der(cert_der)? != key.subject_public_key_info() {
            return Err(Error::Key("the TSA certificate is not for this key".into()));
        }
        match cert.tbs_certificate().get_extension::<ExtendedKeyUsage>().map_err(x509)? {
            Some((true, eku)) if eku.0 == [OID_KP_TIME_STAMPING] => {}
            _ => {
                return Err(Error::Policy(
                    "the TSA certificate must have timeStamping as its only extended key usage, marked critical".into(),
                ));
            }
        }
        let mut certs = vec![cert.clone()];
        for c in chain {
            certs.push(Certificate::from_der(c).map_err(x509)?);
        }
        let tbs = cert.tbs_certificate();
        let ess = SigningCertificateV2 {
            certs: vec![EssCertIdV2 {
                cert_hash: OctetString::new(Sha256::digest(cert_der).to_vec()).map_err(x509)?,
                issuer_serial: IssuerSerial {
                    issuer: vec![GeneralName::DirectoryName(tbs.issuer().clone())],
                    serial_number: tbs.serial_number().clone(),
                },
            }],
        };
        let signing_cert_attr = Any::encode_from(&ess).map_err(x509)?;
        Ok(Tsa { key, alg, cert, cert_der: cert_der.to_vec(), certs, policy, signing_cert_attr })
    }

    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    pub fn key(&self) -> &CaKey {
        &self.key
    }

    /// The policy OID put in every token.
    pub fn policy(&self) -> String {
        self.policy.to_string()
    }

    /// Answer a request. Always returns a DER `TimeStampResp`: a token, or a rejection that
    /// says why.
    pub fn respond(&self, request: &[u8], now: OffsetDateTime) -> (Vec<u8>, Outcome) {
        let result = parse_request(request).and_then(|req| {
            if let Some(p) = &req.req_policy
                && *p != self.policy
            {
                return Err(refuse(
                    Failure::UnacceptedPolicy,
                    format!("this TSA only issues under policy {}", self.policy),
                ));
            }
            self.token(&req, now).map_err(|e| refuse(Failure::SystemFailure, format!("signing failed: {e}")))
        });
        match result {
            Ok((token, serial)) => {
                let resp = TimeStampResp {
                    status: PkiStatusInfo { status: 0, status_string: None, fail_info: None },
                    time_stamp_token: Some(token),
                };
                match resp.to_der() {
                    Ok(der) => (der, Outcome::Granted { serial }),
                    Err(e) => rejection(refuse(Failure::SystemFailure, format!("encoding failed: {e}"))),
                }
            }
            Err(r) => rejection(r),
        }
    }

    /// Build and sign the token. Returns the ContentInfo and the TSTInfo serial in hex.
    fn token(&self, req: &TimeStampReq, now: OffsetDateTime) -> Result<(ContentInfo, String)> {
        let mut serial = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut serial);
        // Positive, with all 16 bytes significant.
        serial[0] = (serial[0] & 0x7f) | 0x40;
        let secs = u64::try_from(now.unix_timestamp()).map_err(|_| Error::Policy("the clock is before 1970".into()))?;
        let tst = TstInfo {
            version: 1,
            policy: self.policy,
            message_imprint: req.message_imprint.clone(),
            serial_number: Int::new(&serial).map_err(x509)?,
            gen_time: GeneralizedTime::from_unix_duration(std::time::Duration::from_secs(secs)).map_err(x509)?,
            accuracy: Some(Accuracy { seconds: Some(1), millis: None, micros: None }),
            ordering: false,
            nonce: req.nonce.clone(),
            tsa: None,
            extensions: None,
        };
        let tst_der = tst.to_der().map_err(x509)?;

        let attr = |oid: ObjectIdentifier, value: Any| -> Result<Attribute> {
            Ok(Attribute { oid, values: SetOfVec::try_from(vec![value]).map_err(x509)? })
        };
        let signed_attrs = SetOfVec::try_from(vec![
            attr(OID_CONTENT_TYPE, Any::encode_from(&OID_CT_TST_INFO).map_err(x509)?)?,
            attr(
                OID_MESSAGE_DIGEST,
                Any::encode_from(&OctetString::new(self.alg.digest(&tst_der)).map_err(x509)?).map_err(x509)?,
            )?,
            attr(OID_SIGNING_CERT_V2, self.signing_cert_attr.clone())?,
        ])
        .map_err(x509)?;
        // The signature covers the attributes encoded as a SET (RFC 5652, section 5.4).
        let signature = self.key.sign_message(&signed_attrs.to_der().map_err(x509)?)?;

        let tbs = self.cert.tbs_certificate();
        let digest_alg = AlgorithmIdentifierOwned { oid: self.alg.digest_oid(), parameters: None };
        let signer = SignerInfo {
            version: CmsVersion::V1,
            sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
                issuer: tbs.issuer().clone(),
                serial_number: tbs.serial_number().clone(),
            }),
            digest_alg: digest_alg.clone(),
            signed_attrs: Some(signed_attrs),
            signature_algorithm: self.alg.signature_alg(),
            signature: OctetString::new(signature).map_err(x509)?,
            unsigned_attrs: None,
        };
        let certificates = if req.cert_req {
            let set: Vec<CertificateChoices> =
                self.certs.iter().cloned().map(CertificateChoices::Certificate).collect();
            Some(CertificateSet::try_from(set).map_err(x509)?)
        } else {
            None
        };
        let sd = SignedData {
            // v3: the encapsulated content is not id-data (RFC 5652, section 5.1).
            version: CmsVersion::V3,
            digest_algorithms: SetOfVec::try_from(vec![digest_alg]).map_err(x509)?,
            encap_content_info: EncapsulatedContentInfo {
                econtent_type: OID_CT_TST_INFO,
                econtent: Some(Any::encode_from(&OctetString::new(tst_der).map_err(x509)?).map_err(x509)?),
            },
            certificates,
            crls: None,
            signer_infos: SignerInfos::try_from(vec![signer]).map_err(x509)?,
        };
        let token = ContentInfo { content_type: OID_SIGNED_DATA, content: Any::encode_from(&sd).map_err(x509)? };
        Ok((token, hex::encode(serial)))
    }
}

/// A DER `TimeStampReq` for a SHA-256 hash, asking for the certificates. For Notario's own
/// use: the audit log checkpoints timestamp their head hash this way.
pub fn request_for_sha256(digest: &[u8; 32]) -> Result<Vec<u8>> {
    TimeStampReq {
        version: 1,
        message_imprint: MessageImprint {
            hash_algorithm: AlgorithmIdentifierOwned { oid: OID_SHA256, parameters: None },
            hashed_message: OctetString::new(digest.to_vec()).map_err(x509)?,
        },
        req_policy: None,
        nonce: None,
        cert_req: true,
        extensions: None,
    }
    .to_der()
    .map_err(x509)
}

/// Check a `TimeStampResp` this or an earlier TSA of the same intermediate issued: granted, for
/// the SHA-256 `digest`, signed by a timestamping certificate in the token that `issuer_der`
/// (the intermediate) signed. Returns the time it states. Bounded like requests: the caller
/// reads it from its own database, but a tampered one must fail cleanly, never panic.
pub fn verify_response(resp: &[u8], digest: &[u8; 32], issuer_der: &[u8]) -> Result<OffsetDateTime> {
    use aws_lc_rs::signature;
    const MAX_RESPONSE: usize = 64 * 1024;
    if resp.len() > MAX_RESPONSE {
        return Err(Error::Policy("the timestamp response is too large".into()));
    }
    let r = TimeStampResp::from_der(resp).map_err(x509)?;
    if r.status.status != 0 {
        return Err(Error::Policy("the timestamp was not granted".into()));
    }
    let token = r.time_stamp_token.ok_or_else(|| Error::Policy("no timestamp token".into()))?;
    if token.content_type != OID_SIGNED_DATA {
        return Err(Error::Policy("the token is not SignedData".into()));
    }
    let sd = token.content.decode_as::<SignedData>().map_err(x509)?;
    if sd.encap_content_info.econtent_type != OID_CT_TST_INFO {
        return Err(Error::Policy("the token does not hold a TSTInfo".into()));
    }
    let tst_der = sd
        .encap_content_info
        .econtent
        .as_ref()
        .ok_or_else(|| Error::Policy("the token has no content".into()))?
        .decode_as::<OctetString>()
        .map_err(x509)?;
    let tst = TstInfo::from_der(tst_der.as_bytes()).map_err(x509)?;
    if tst.message_imprint.hash_algorithm.oid != OID_SHA256 || tst.message_imprint.hashed_message.as_bytes() != digest {
        return Err(Error::Policy("the token is for another hash".into()));
    }
    let si = sd.signer_infos.0.get(0).ok_or_else(|| Error::Policy("the token has no signer".into()))?;
    let SignerIdentifier::IssuerAndSerialNumber(sid) = &si.sid else {
        return Err(Error::Policy("the signer is not named by issuer and serial".into()));
    };
    let cert = sd
        .certificates
        .as_ref()
        .and_then(|set| {
            set.0.iter().find_map(|c| match c {
                CertificateChoices::Certificate(c)
                    if c.tbs_certificate().issuer() == &sid.issuer
                        && c.tbs_certificate().serial_number() == &sid.serial_number =>
                {
                    Some(c.clone())
                }
                _ => None,
            })
        })
        .ok_or_else(|| Error::Policy("the token does not carry its signer's certificate".into()))?;
    let cert_der = cert.to_der().map_err(x509)?;
    crate::inspect::verify_signed_by(&cert_der, issuer_der)?;
    match cert.tbs_certificate().get_extension::<ExtendedKeyUsage>().map_err(x509)? {
        Some((_, eku)) if eku.0.contains(&OID_KP_TIME_STAMPING) => {}
        _ => return Err(Error::Policy("the signer is not a timestamping certificate".into())),
    }
    let attrs = si.signed_attrs.as_ref().ok_or_else(|| Error::Policy("the token has no signed attributes".into()))?;
    let md = attrs
        .iter()
        .find(|a| a.oid == OID_MESSAGE_DIGEST)
        .and_then(|a| a.values.get(0))
        .ok_or_else(|| Error::Policy("the token has no message digest".into()))?
        .decode_as::<OctetString>()
        .map_err(x509)?;
    let (alg, computed): (&'static dyn signature::VerificationAlgorithm, Vec<u8>) = match si.signature_algorithm.oid {
        OID_ECDSA_SHA256 => (&signature::ECDSA_P256_SHA256_ASN1, Sha256::digest(tst_der.as_bytes()).to_vec()),
        OID_ECDSA_SHA384 => (&signature::ECDSA_P384_SHA384_ASN1, Sha384::digest(tst_der.as_bytes()).to_vec()),
        OID_SHA256_RSA => (&signature::RSA_PKCS1_2048_8192_SHA256, Sha256::digest(tst_der.as_bytes()).to_vec()),
        other => return Err(Error::Policy(format!("unsupported signature algorithm {other}"))),
    };
    if md.as_bytes() != computed {
        return Err(Error::Policy("the message digest does not match the TSTInfo".into()));
    }
    let key = cert.tbs_certificate().subject_public_key_info().subject_public_key.raw_bytes();
    signature::UnparsedPublicKey::new(alg, key)
        .verify(&attrs.to_der().map_err(x509)?, si.signature.as_bytes())
        .map_err(|_| Error::Policy("the token's signature does not verify".into()))?;
    OffsetDateTime::from_unix_timestamp(tst.gen_time.to_unix_duration().as_secs() as i64)
        .map_err(|e| Error::Policy(format!("the token's time: {e}")))
}

fn rejection(r: Refusal) -> (Vec<u8>, Outcome) {
    let resp = TimeStampResp {
        status: PkiStatusInfo {
            status: 2,
            status_string: Some(vec![r.message.clone()]),
            fail_info: Some(r.failure.bit_string()),
        },
        time_stamp_token: None,
    };
    // A status, one short string and a bit string always encode.
    let der = resp.to_der().unwrap_or_default();
    (der, Outcome::Rejected(r))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ca::{CaUrls, CertificateAuthority, Subject, create_root};
    use crate::{KeyAlgorithm, KeyPair};

    struct Setup {
        tsa: Tsa,
        root_der: Vec<u8>,
        int_der: Vec<u8>,
    }

    fn setup(alg: KeyAlgorithm) -> Setup {
        let (root_key, root) = create_root(&Subject::cn("Test Root"), KeyAlgorithm::EcdsaP256, None).unwrap();
        let root_ca = CertificateAuthority::new(&root.pem, root_key).unwrap();
        let int_key = KeyAlgorithm::EcdsaP256.generate().unwrap();
        let csr = crate::csr::parse_csr(
            crate::ca::create_ca_csr(&Subject::cn("Test Intermediate"), &CaKey::from(int_key.clone_key()))
                .unwrap()
                .as_bytes(),
        )
        .unwrap();
        let int = root_ca.sign_intermediate(&csr, &Default::default()).unwrap();
        let int_ca = CertificateAuthority::new(&int.pem, int_key).unwrap();
        let key = alg.generate().unwrap();
        let cert = int_ca
            .issue_timestamping(&Subject::cn("Test TSA"), &key.subject_public_key_info(), 365, &CaUrls::default())
            .unwrap();
        let tsa = Tsa::new(key.into(), &cert.der, std::slice::from_ref(&int.der), DEFAULT_POLICY).unwrap();
        Setup { tsa, root_der: root.der, int_der: int.der }
    }

    trait CloneKey {
        fn clone_key(&self) -> KeyPair;
    }
    impl CloneKey for KeyPair {
        fn clone_key(&self) -> KeyPair {
            crate::keys::load_pkcs8_der(&self.serialize_der()).unwrap()
        }
    }

    fn request(alg: &str, len: usize, nonce: Option<&[u8]>, cert_req: bool) -> Vec<u8> {
        TimeStampReq {
            version: 1,
            message_imprint: MessageImprint {
                hash_algorithm: AlgorithmIdentifierOwned { oid: ObjectIdentifier::new(alg).unwrap(), parameters: None },
                hashed_message: OctetString::new(vec![0xab; len]).unwrap(),
            },
            req_policy: None,
            nonce: nonce.map(|n| Int::new(n).unwrap()),
            cert_req,
            extensions: None,
        }
        .to_der()
        .unwrap()
    }

    fn decode(resp: &[u8]) -> TimeStampResp {
        let r = TimeStampResp::from_der(resp).unwrap();
        assert_eq!(r.to_der().unwrap(), resp, "the response is DER");
        r
    }

    fn signed_data(resp: &[u8]) -> SignedData {
        let token = decode(resp).time_stamp_token.expect("a token");
        assert_eq!(token.content_type, OID_SIGNED_DATA);
        token.content.decode_as::<SignedData>().unwrap()
    }

    fn tst_info(sd: &SignedData) -> TstInfo {
        let econtent = sd.encap_content_info.econtent.as_ref().unwrap();
        TstInfo::from_der(econtent.decode_as::<OctetString>().unwrap().as_bytes()).unwrap()
    }

    fn verify(s: &Setup, sd: &SignedData, alg: KeyAlgorithm) {
        let si = sd.signer_infos.0.get(0).unwrap();
        let attrs = si.signed_attrs.as_ref().unwrap();
        let msg = attrs.to_der().unwrap();
        // The message digest attribute is the hash of the TSTInfo.
        let tst_der = sd.encap_content_info.econtent.as_ref().unwrap().decode_as::<OctetString>().unwrap();
        let md = attrs.iter().find(|a| a.oid == OID_MESSAGE_DIGEST).unwrap();
        let md = md.values.get(0).unwrap().decode_as::<OctetString>().unwrap();
        assert_eq!(md.as_bytes(), s.tsa.alg.digest(tst_der.as_bytes()));
        let ct = attrs.iter().find(|a| a.oid == OID_CONTENT_TYPE).unwrap();
        assert_eq!(ct.values.get(0).unwrap().decode_as::<ObjectIdentifier>().unwrap(), OID_CT_TST_INFO);
        assert!(attrs.iter().any(|a| a.oid == OID_SIGNING_CERT_V2));
        let verify_alg: &dyn aws_lc_rs::signature::VerificationAlgorithm = match alg {
            KeyAlgorithm::EcdsaP256 => &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1,
            KeyAlgorithm::EcdsaP384 => &aws_lc_rs::signature::ECDSA_P384_SHA384_ASN1,
            _ => &aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA256,
        };
        aws_lc_rs::signature::UnparsedPublicKey::new(verify_alg, s.tsa.key().der_bytes())
            .verify(&msg, si.signature.as_bytes())
            .expect("the signature verifies");
        crate::inspect::verify_signed_by(&s.int_der, &s.root_der).unwrap();
        crate::inspect::verify_signed_by(s.tsa.cert_der(), &s.int_der).unwrap();
    }

    #[test]
    fn grants_a_token_for_each_key_type() {
        for alg in [KeyAlgorithm::EcdsaP256, KeyAlgorithm::EcdsaP384, KeyAlgorithm::Rsa2048] {
            let s = setup(alg);
            let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
            let (resp, outcome) = s.tsa.respond(&request("2.16.840.1.101.3.4.2.1", 32, Some(&[1, 2, 3, 4]), true), now);
            let Outcome::Granted { serial } = outcome else { panic!("{outcome:?}") };
            assert_eq!(serial.len(), 32);
            let sd = signed_data(&resp);
            assert_eq!(sd.version, CmsVersion::V3);
            assert_eq!(sd.certificates.as_ref().unwrap().0.len(), 2, "TSA certificate and intermediate");
            let tst = tst_info(&sd);
            assert_eq!(tst.policy.to_string(), DEFAULT_POLICY);
            assert_eq!(tst.nonce.unwrap().as_bytes(), [1, 2, 3, 4]);
            assert_eq!(tst.gen_time.to_unix_duration().as_secs(), 1_800_000_000);
            assert_eq!(tst.message_imprint.hashed_message.as_bytes(), [0xab; 32]);
            assert_eq!(tst.accuracy.unwrap().seconds, Some(1));
            verify(&s, &sd, alg);
        }
    }

    #[test]
    fn certificates_only_on_request_and_every_imprint() {
        let s = setup(KeyAlgorithm::EcdsaP256);
        for (oid, len) in
            [("2.16.840.1.101.3.4.2.1", 32), ("2.16.840.1.101.3.4.2.2", 48), ("2.16.840.1.101.3.4.2.3", 64)]
        {
            let (resp, outcome) = s.tsa.respond(&request(oid, len, None, false), OffsetDateTime::now_utc());
            assert!(matches!(outcome, Outcome::Granted { .. }), "{outcome:?}");
            let sd = signed_data(&resp);
            assert!(sd.certificates.is_none());
            assert!(tst_info(&sd).nonce.is_none());
        }
    }

    fn rejected(s: &Setup, req: &[u8]) -> Failure {
        let (resp, outcome) = s.tsa.respond(req, OffsetDateTime::now_utc());
        let r = decode(&resp);
        assert_eq!(r.status.status, 2);
        assert!(r.time_stamp_token.is_none());
        let Outcome::Rejected(refusal) = outcome else { panic!("granted") };
        assert_eq!(r.status.fail_info.unwrap(), refusal.failure.bit_string());
        refusal.failure
    }

    #[test]
    fn rejections() {
        let s = setup(KeyAlgorithm::EcdsaP256);
        assert_eq!(rejected(&s, b"not a request"), Failure::BadDataFormat);
        assert_eq!(rejected(&s, &vec![0x30; MAX_REQUEST + 1]), Failure::BadDataFormat);
        // certReq FALSE written out: DER leaves a DEFAULT value out.
        let mut explicit = request("2.16.840.1.101.3.4.2.1", 32, None, false);
        explicit.extend([0x01, 0x01, 0x00]);
        explicit[1] += 3;
        assert_eq!(rejected(&s, &explicit), Failure::BadDataFormat);
        // SHA-1
        assert_eq!(rejected(&s, &request("1.3.14.3.2.26", 20, None, false)), Failure::BadAlg);
        // SHA-256 OID with a SHA-1-sized hash
        assert_eq!(rejected(&s, &request("2.16.840.1.101.3.4.2.1", 20, None, false)), Failure::BadAlg);
        assert_eq!(rejected(&s, &request("2.16.840.1.101.3.4.2.1", 32, Some(&[0x11; 65]), false)), Failure::BadRequest);

        let mut req = TimeStampReq::from_der(&request("2.16.840.1.101.3.4.2.1", 32, None, false)).unwrap();
        req.version = 2;
        assert_eq!(rejected(&s, &req.to_der().unwrap()), Failure::BadRequest);
        req.version = 1;
        req.req_policy = Some(ObjectIdentifier::new_unwrap("1.2.3.4"));
        assert_eq!(rejected(&s, &req.to_der().unwrap()), Failure::UnacceptedPolicy);
        req.req_policy = Some(ObjectIdentifier::new_unwrap(DEFAULT_POLICY));
        assert!(matches!(s.tsa.respond(&req.to_der().unwrap(), OffsetDateTime::now_utc()).1, Outcome::Granted { .. }));
        req.extensions = Some(vec![x509_cert::ext::Extension {
            extn_id: ObjectIdentifier::new_unwrap("1.2.3.4"),
            critical: false,
            extn_value: OctetString::new(vec![5]).unwrap(),
        }]);
        assert_eq!(rejected(&s, &req.to_der().unwrap()), Failure::UnacceptedExtension);
    }

    /// `openssl ts -query | respond | openssl ts -verify`, when openssl is on PATH.
    #[test]
    fn openssl_verifies_the_token() {
        use std::process::Command;
        if !Command::new("openssl").arg("version").output().is_ok_and(|o| o.status.success()) {
            eprintln!("openssl not found; skipping");
            return;
        }
        let mut id = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut id);
        let dir = std::env::temp_dir().join(format!("notario-tsa-{}", hex::encode(id)));
        std::fs::create_dir_all(&dir).unwrap();
        let run = |args: &[&str]| {
            let o = Command::new("openssl").args(args).current_dir(&dir).output().unwrap();
            assert!(o.status.success(), "openssl {args:?}: {}", String::from_utf8_lossy(&o.stderr));
            String::from_utf8_lossy(&o.stdout).into_owned()
        };
        std::fs::write(dir.join("data"), b"hello, timestamp").unwrap();
        for alg in [KeyAlgorithm::EcdsaP256, KeyAlgorithm::EcdsaP384, KeyAlgorithm::Rsa2048] {
            let s = setup(alg);
            std::fs::write(dir.join("root.pem"), crate::export::cert_pem(&s.root_der)).unwrap();
            std::fs::write(dir.join("int.pem"), crate::export::cert_pem(&s.int_der)).unwrap();
            std::fs::write(dir.join("tsa.pem"), crate::export::cert_pem(s.tsa.cert_der())).unwrap();
            for (digest, cert) in [("-sha256", true), ("-sha384", false), ("-sha512", true)] {
                let mut q = vec!["ts", "-query", "-data", "data", digest, "-out", "req.tsq"];
                if cert {
                    q.push("-cert");
                }
                run(&q);
                let (resp, outcome) =
                    s.tsa.respond(&std::fs::read(dir.join("req.tsq")).unwrap(), OffsetDateTime::now_utc());
                assert!(matches!(outcome, Outcome::Granted { .. }), "{outcome:?}");
                std::fs::write(dir.join("resp.tsr"), resp).unwrap();
                let text = run(&["ts", "-reply", "-in", "resp.tsr", "-text"]);
                assert!(text.contains("Status: Granted"), "{text}");
                assert!(text.contains(DEFAULT_POLICY), "{text}");
                let mut v = vec!["ts", "-verify", "-data", "data", "-in", "resp.tsr", "-CAfile", "root.pem"];
                // Without certReq the token carries no certificates: the verifier brings them.
                v.extend(if cert { ["-untrusted", "int.pem"] } else { ["-untrusted", "tsa.pem"] });
                if !cert {
                    std::fs::write(
                        dir.join("tsa.pem"),
                        crate::export::cert_pem(s.tsa.cert_der()) + &crate::export::cert_pem(&s.int_der),
                    )
                    .unwrap();
                }
                let out = run(&v);
                assert!(out.contains("Verification: OK"), "{out}");
                // The request itself checks nonce and imprint too.
                let out = run(&[
                    "ts",
                    "-verify",
                    "-queryfile",
                    "req.tsq",
                    "-in",
                    "resp.tsr",
                    "-CAfile",
                    "root.pem",
                    "-untrusted",
                    "tsa.pem",
                ]);
                assert!(out.contains("Verification: OK"), "{out}");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn own_requests_verify() {
        for alg in [KeyAlgorithm::EcdsaP256, KeyAlgorithm::EcdsaP384, KeyAlgorithm::Rsa2048] {
            let s = setup(alg);
            let digest = [0x5a; 32];
            let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
            let (resp, outcome) = s.tsa.respond(&request_for_sha256(&digest).unwrap(), now);
            assert!(matches!(outcome, Outcome::Granted { .. }), "{outcome:?}");
            assert_eq!(verify_response(&resp, &digest, &s.int_der).unwrap(), now);
            // Another hash, another intermediate, a changed byte: refused.
            assert!(verify_response(&resp, &[0x5b; 32], &s.int_der).is_err());
            assert!(verify_response(&resp, &digest, &setup(KeyAlgorithm::EcdsaP256).int_der).is_err());
            // What the signature covers must not change: every byte of the TSTInfo, the TSA
            // certificate, and the signature at the end. (The digestAlgorithms set and the copy
            // of the intermediate are not signed; verification uses the trusted intermediate.)
            let sd = signed_data(&resp);
            let tst = sd.encap_content_info.econtent.as_ref().unwrap().decode_as::<OctetString>().unwrap();
            let covered = [tst.as_bytes().to_vec(), s.tsa.cert_der().to_vec()];
            for part in &covered {
                let at = resp.windows(part.len()).position(|w| w == part.as_slice()).expect("part in the response");
                for i in (at..at + part.len()).step_by(3) {
                    let mut bad = resp.clone();
                    bad[i] ^= 0x01;
                    assert!(verify_response(&bad, &digest, &s.int_der).is_err(), "byte {i} changed");
                }
            }
            let mut bad = resp.clone();
            *bad.last_mut().unwrap() ^= 0x01;
            assert!(verify_response(&bad, &digest, &s.int_der).is_err(), "signature changed");
        }
    }

    #[test]
    fn fail_info_bits() {
        // badAlg is bit 0: one byte, seven unused bits.
        assert_eq!(Failure::BadAlg.bit_string().to_der().unwrap(), [0x03, 0x02, 0x07, 0x80]);
        // systemFailure is bit 25.
        assert_eq!(Failure::SystemFailure.bit_string().to_der().unwrap(), [0x03, 0x05, 0x06, 0, 0, 0, 0x40]);
    }

    #[test]
    fn refuses_a_certificate_without_the_eku() {
        let (root_key, root) = create_root(&Subject::cn("Test Root"), KeyAlgorithm::EcdsaP256, None).unwrap();
        let err = Tsa::new(root_key.into(), &root.der, &[], DEFAULT_POLICY).unwrap_err();
        assert!(err.to_string().contains("timeStamping"), "{err}");
        let other = KeyAlgorithm::EcdsaP256.generate().unwrap();
        let s = setup(KeyAlgorithm::EcdsaP256);
        let err = Tsa::new(other.into(), s.tsa.cert_der(), &[], DEFAULT_POLICY).unwrap_err();
        assert!(err.to_string().contains("not for this key"), "{err}");
    }

    #[test]
    fn issue_leaf_refuses_timestamping() {
        let (root_key, root) = create_root(&Subject::cn("Test Root"), KeyAlgorithm::EcdsaP256, None).unwrap();
        let ca = CertificateAuthority::new(&root.pem, root_key).unwrap();
        let key = KeyAlgorithm::EcdsaP256.generate().unwrap();
        let req = crate::LeafRequest {
            profile: crate::Profile::Timestamping,
            subject: Subject::cn("x"),
            sans: vec![],
            days: 30,
            client_auth: false,
        };
        assert!(ca.issue_leaf_with_key(&req, &key, &CaUrls::default()).is_err());
    }
}
