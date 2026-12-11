//! An OCSP responder (RFC 6960): parse an `OCSPRequest`, answer with a signed `OCSPResponse`.
//!
//! The responder signs with a delegated certificate issued by the intermediate (EKU
//! OCSPSigning, id-pkix-ocsp-nocheck), through [`CaKey`], so its key can live in a sealed file or
//! on a PKCS#11 token. It answers for certificates of that one intermediate: a CertID naming
//! another issuer gets `unknown`.
//!
//! Requests come from anyone who can reach `/ocsp`, so parsing is bounded like the TSA's: at
//! most [`MAX_REQUEST`] bytes and [`MAX_CERTS`] certificates, strict DER, and every field checked
//! before anything is signed. A request that fails a check gets an error response
//! (`malformedRequest`), never a panic.
//!
//! The caller looks up each certificate's status ([`Status`]) between [`parse_request`] and
//! [`Responder::respond`], so this module never touches the database.

use crate::tsa::KeyAlg;
use crate::{CaKey, Error, Result};
use der::asn1::{Any, BitString, GeneralizedTime, Int, ObjectIdentifier, OctetString};
use der::{Decode, Encode, Sequence, Tag, TagNumber, Tagged};
use rcgen::PublicKeyData;
use sha2::{Digest, Sha256, Sha384, Sha512};
use time::OffsetDateTime;
use x509_cert::Certificate;
use x509_cert::ext::Extensions;
use x509_cert::ext::pkix::ExtendedKeyUsage;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::spki::AlgorithmIdentifierOwned;

/// Largest request accepted. One CertID with SHA-256 and a nonce is under 150 bytes.
pub const MAX_REQUEST: usize = 4096;
/// Most certificates asked about in one request.
pub const MAX_CERTS: usize = 10;
/// Largest nonce extension value accepted, in bytes. RFC 8954 allows 1 to 32 octets, wrapped in
/// an OCTET STRING; OpenSSL sends 16.
pub const MAX_NONCE: usize = 64;
/// Content type of a request (RFC 6960, appendix C.1).
pub const REQUEST_CONTENT_TYPE: &str = "application/ocsp-request";
/// Content type of a response.
pub const RESPONSE_CONTENT_TYPE: &str = "application/ocsp-response";

const OID_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.14.3.2.26");
const OID_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const OID_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
const OID_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");
const OID_NONCE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.2");
const OID_BASIC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.1");
const OID_KP_OCSP_SIGNING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.9");

/// ```text
/// CertID ::= SEQUENCE {
///     hashAlgorithm       AlgorithmIdentifier,
///     issuerNameHash      OCTET STRING, -- Hash of issuer's DN
///     issuerKeyHash       OCTET STRING, -- Hash of issuer's public key
///     serialNumber        CertificateSerialNumber }
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct CertId {
    pub hash_algorithm: AlgorithmIdentifierOwned,
    pub issuer_name_hash: OctetString,
    pub issuer_key_hash: OctetString,
    pub serial_number: Int,
}

impl CertId {
    /// The serial in lowercase hex without leading zeros, as the certificate inventory stores
    /// it. `None` for a negative or empty serial, which this CA never issues.
    pub fn serial_hex(&self) -> Option<String> {
        let b = self.serial_number.as_bytes();
        if b.is_empty() || b[0] & 0x80 != 0 {
            return None;
        }
        let s = hex::encode(b);
        let s = s.trim_start_matches('0');
        Some(if s.is_empty() { "0".into() } else { s.to_string() })
    }

    /// The serial's bytes without the sign byte.
    pub fn serial_bytes(&self) -> &[u8] {
        let b = self.serial_number.as_bytes();
        match b {
            [0, rest @ ..] if !rest.is_empty() => rest,
            _ => b,
        }
    }
}

/// ```text
/// Request ::= SEQUENCE {
///     reqCert                     CertID,
///     singleRequestExtensions     [0] EXPLICIT Extensions OPTIONAL }
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct Request {
    req_cert: CertId,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    single_request_extensions: Option<Extensions>,
}

/// ```text
/// TBSRequest ::= SEQUENCE {
///     version             [0] EXPLICIT Version DEFAULT v1,
///     requestorName       [1] EXPLICIT GeneralName OPTIONAL,
///     requestList             SEQUENCE OF Request,
///     requestExtensions   [2] EXPLICIT Extensions OPTIONAL }
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct TbsRequest {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", default = "Default::default")]
    version: u8,
    #[asn1(context_specific = "1", tag_mode = "EXPLICIT", optional = "true")]
    requestor_name: Option<GeneralName>,
    request_list: Vec<Request>,
    #[asn1(context_specific = "2", tag_mode = "EXPLICIT", optional = "true")]
    request_extensions: Option<Extensions>,
}

/// ```text
/// OCSPRequest ::= SEQUENCE {
///     tbsRequest                  TBSRequest,
///     optionalSignature   [0]     EXPLICIT Signature OPTIONAL }
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct OcspRequest {
    tbs_request: TbsRequest,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    optional_signature: Option<Any>,
}

/// ```text
/// SingleResponse ::= SEQUENCE {
///     certID                       CertID,
///     certStatus                   CertStatus,
///     thisUpdate                   GeneralizedTime,
///     nextUpdate         [0]       EXPLICIT GeneralizedTime OPTIONAL,
///     singleExtensions   [1]       EXPLICIT Extensions OPTIONAL }
/// ```
/// `certStatus` is a CHOICE of implicitly tagged values, built by hand as an [`Any`].
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct SingleResponse {
    cert_id: CertId,
    cert_status: Any,
    this_update: GeneralizedTime,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    next_update: Option<GeneralizedTime>,
    #[asn1(context_specific = "1", tag_mode = "EXPLICIT", optional = "true")]
    single_extensions: Option<Extensions>,
}

/// ```text
/// ResponseData ::= SEQUENCE {
///     version              [0] EXPLICIT Version DEFAULT v1,
///     responderID              ResponderID,
///     producedAt               GeneralizedTime,
///     responses                SEQUENCE OF SingleResponse,
///     responseExtensions   [1] EXPLICIT Extensions OPTIONAL }
/// ```
/// The version is always v1, which DER leaves out. `responderID` is `byKey [2] EXPLICIT KeyHash`,
/// built as an [`Any`].
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct ResponseData {
    responder_id: Any,
    produced_at: GeneralizedTime,
    responses: Vec<SingleResponse>,
    #[asn1(context_specific = "1", tag_mode = "EXPLICIT", optional = "true")]
    response_extensions: Option<Extensions>,
}

/// ```text
/// BasicOCSPResponse ::= SEQUENCE {
///     tbsResponseData      ResponseData,
///     signatureAlgorithm   AlgorithmIdentifier,
///     signature            BIT STRING,
///     certs            [0] EXPLICIT SEQUENCE OF Certificate OPTIONAL }
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct BasicOcspResponse {
    tbs_response_data: ResponseData,
    signature_algorithm: AlgorithmIdentifierOwned,
    signature: BitString,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    certs: Option<Vec<Certificate>>,
}

/// `ResponseBytes ::= SEQUENCE { responseType OBJECT IDENTIFIER, response OCTET STRING }`
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct ResponseBytes {
    response_type: ObjectIdentifier,
    response: OctetString,
}

/// ```text
/// OCSPResponse ::= SEQUENCE {
///     responseStatus         OCSPResponseStatus,
///     responseBytes      [0] EXPLICIT ResponseBytes OPTIONAL }
/// ```
/// `responseStatus` is an ENUMERATED, built as an [`Any`].
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct OcspResponse {
    response_status: Any,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    response_bytes: Option<ResponseBytes>,
}

/// An `OCSPResponseStatus` other than successful (RFC 6960, section 4.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorStatus {
    /// Not a DER `OCSPRequest`, too large, too many certificates, or an unsupported critical
    /// extension.
    MalformedRequest,
    /// Signing or encoding failed.
    InternalError,
    /// The responder is busy or not set up.
    TryLater,
}

impl ErrorStatus {
    fn code(self) -> u8 {
        match self {
            ErrorStatus::MalformedRequest => 1,
            ErrorStatus::InternalError => 2,
            ErrorStatus::TryLater => 3,
        }
    }

    /// Short name, for logs and metrics.
    pub fn as_str(self) -> &'static str {
        match self {
            ErrorStatus::MalformedRequest => "malformedRequest",
            ErrorStatus::InternalError => "internalError",
            ErrorStatus::TryLater => "tryLater",
        }
    }
}

/// A response that carries only an error status. Always encodes.
pub fn error_response(status: ErrorStatus) -> Vec<u8> {
    // SEQUENCE { ENUMERATED status }
    vec![0x30, 0x03, 0x0a, 0x01, status.code()]
}

/// A refused request: why, for logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub status: ErrorStatus,
    pub message: String,
}

fn refuse(message: impl Into<String>) -> Refusal {
    Refusal { status: ErrorStatus::MalformedRequest, message: message.into() }
}

/// A checked request: the certificates asked about, in order, and the nonce extension to echo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRequest {
    pub certs: Vec<CertId>,
    /// The nonce extension as the client sent it (echoed unchanged).
    nonce: Option<x509_cert::ext::Extension>,
}

impl ParsedRequest {
    /// Whether the request carries a nonce. Responses to requests without one are the same for
    /// everyone, so they can be cached.
    pub fn has_nonce(&self) -> bool {
        self.nonce.is_some()
    }
}

/// The hash algorithms a CertID may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HashAlg {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlg {
    fn from_oid(oid: &ObjectIdentifier) -> Option<Self> {
        match *oid {
            OID_SHA1 => Some(HashAlg::Sha1),
            OID_SHA256 => Some(HashAlg::Sha256),
            OID_SHA384 => Some(HashAlg::Sha384),
            OID_SHA512 => Some(HashAlg::Sha512),
            _ => None,
        }
    }

    fn hash(self, data: &[u8]) -> Vec<u8> {
        match self {
            HashAlg::Sha1 => {
                aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY, data).as_ref().to_vec()
            }
            HashAlg::Sha256 => Sha256::digest(data).to_vec(),
            HashAlg::Sha384 => Sha384::digest(data).to_vec(),
            HashAlg::Sha512 => Sha512::digest(data).to_vec(),
        }
    }
}

/// Decode and check a request. Everything a client sends goes through here first.
pub fn parse_request(der: &[u8]) -> std::result::Result<ParsedRequest, Refusal> {
    if der.len() > MAX_REQUEST {
        return Err(refuse(format!("the request is larger than {MAX_REQUEST} bytes")));
    }
    let req = OcspRequest::from_der(der).map_err(|e| refuse(format!("not a DER OCSPRequest: {e}")))?;
    // As in the TSA: the decoder tolerates some non-DER forms (an explicit default version);
    // DER has one encoding per value.
    if req.to_der().ok().as_deref() != Some(der) {
        return Err(refuse("the request is not DER"));
    }
    let tbs = req.tbs_request;
    if tbs.version != 0 {
        return Err(refuse(format!("unsupported version {}", tbs.version)));
    }
    if tbs.request_list.is_empty() {
        return Err(refuse("the request asks about no certificate"));
    }
    if tbs.request_list.len() > MAX_CERTS {
        return Err(refuse(format!("the request asks about more than {MAX_CERTS} certificates")));
    }
    let mut nonce = None;
    for ext in tbs.request_extensions.unwrap_or_default() {
        if ext.extn_id == OID_NONCE {
            let len = ext.extn_value.as_bytes().len();
            if len == 0 || len > MAX_NONCE {
                return Err(refuse(format!("the nonce must be 1 to {MAX_NONCE} bytes")));
            }
            if nonce.is_some() {
                return Err(refuse("the request has two nonces"));
            }
            nonce = Some(ext);
        } else if ext.critical {
            return Err(refuse(format!("unsupported critical extension {}", ext.extn_id)));
        }
    }
    let mut certs = Vec::with_capacity(tbs.request_list.len());
    for r in tbs.request_list {
        if r.single_request_extensions.unwrap_or_default().iter().any(|e| e.critical) {
            return Err(refuse("unsupported critical extension in a single request"));
        }
        certs.push(r.req_cert);
    }
    Ok(ParsedRequest { certs, nonce })
}

/// What the caller found for one certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Good,
    /// Revoked at that time, with the CRLReason code (RFC 5280, section 5.3.1) when known.
    Revoked {
        at: OffsetDateTime,
        reason: Option<u8>,
    },
    /// Not issued by this intermediate, or not in the inventory.
    Unknown,
}

impl Status {
    /// Short name, for logs and metrics.
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Good => "good",
            Status::Revoked { .. } => "revoked",
            Status::Unknown => "unknown",
        }
    }
}

/// The CRLReason code for a revocation reason name, as [`crate::ca::parse_reason`] reads them.
pub fn reason_code(reason: &str) -> Option<u8> {
    use rcgen::RevocationReason as R;
    Some(match crate::ca::parse_reason(reason)? {
        R::Unspecified => 0,
        R::KeyCompromise => 1,
        R::CaCompromise => 2,
        R::AffiliationChanged => 3,
        R::Superseded => 4,
        R::CessationOfOperation => 5,
        R::CertificateHold => 6,
        R::RemoveFromCrl => 8,
        R::PrivilegeWithdrawn => 9,
        R::AaCompromise => 10,
    })
}

fn x509(e: impl std::fmt::Display) -> Error {
    Error::X509(e.to_string())
}

fn gen_time(t: OffsetDateTime) -> Result<GeneralizedTime> {
    let secs = u64::try_from(t.unix_timestamp()).map_err(|_| Error::Policy("the time is before 1970".into()))?;
    GeneralizedTime::from_unix_duration(std::time::Duration::from_secs(secs)).map_err(x509)
}

fn context(number: u32, constructed: bool, value: Vec<u8>) -> Result<Any> {
    Any::new(Tag::ContextSpecific { constructed, number: TagNumber(number) }, value).map_err(x509)
}

/// An OCSP responder for one intermediate: the delegated key and certificate, and the
/// intermediate's name and key, hashed the ways a CertID may name them.
pub struct Responder {
    key: CaKey,
    alg: KeyAlg,
    cert: Certificate,
    cert_der: Vec<u8>,
    /// `byKey`: SHA-1 of the responder certificate's subjectPublicKey.
    key_hash: Vec<u8>,
    /// The intermediate's subject (DER) and subjectPublicKey bits.
    issuer_name: Vec<u8>,
    issuer_key: Vec<u8>,
}

impl std::fmt::Debug for Responder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Responder").field("backend", &self.key.backend()).finish()
    }
}

impl Responder {
    /// `cert_der` must be an OCSP signing certificate for `key`, issued by `issuer_der` (the
    /// intermediate whose certificates this responder answers for).
    pub fn new(key: CaKey, cert_der: &[u8], issuer_der: &[u8]) -> Result<Self> {
        let alg = KeyAlg::of(&key)
            .ok_or_else(|| Error::Key("the OCSP responder key must be ECDSA P-256, P-384 or RSA".into()))?;
        let cert = Certificate::from_der(cert_der).map_err(x509)?;
        if crate::inspect::spki_der(cert_der)? != key.subject_public_key_info() {
            return Err(Error::Key("the OCSP responder certificate is not for this key".into()));
        }
        match cert.tbs_certificate().get_extension::<ExtendedKeyUsage>().map_err(x509)? {
            Some((_, eku)) if eku.0 == [OID_KP_OCSP_SIGNING] => {}
            _ => {
                return Err(Error::Policy(
                    "the OCSP responder certificate must have OCSPSigning as its only extended key usage".into(),
                ));
            }
        }
        crate::inspect::verify_signed_by(cert_der, issuer_der)?;
        let issuer = Certificate::from_der(issuer_der).map_err(x509)?;
        let itbs = issuer.tbs_certificate();
        let issuer_name = itbs.subject().to_der().map_err(x509)?;
        let issuer_key = itbs.subject_public_key_info().subject_public_key.raw_bytes().to_vec();
        let key_hash =
            HashAlg::Sha1.hash(cert.tbs_certificate().subject_public_key_info().subject_public_key.raw_bytes());
        Ok(Responder { key, alg, cert, cert_der: cert_der.to_vec(), key_hash, issuer_name, issuer_key })
    }

    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    pub fn key(&self) -> &CaKey {
        &self.key
    }

    /// Whether `id` names this responder's intermediate (any supported hash algorithm). The
    /// caller answers `unknown` for the others without looking anything up.
    pub fn is_ours(&self, id: &CertId) -> bool {
        let Some(h) = HashAlg::from_oid(&id.hash_algorithm.oid) else { return false };
        // Parameters are absent or NULL; anything else is not a hash we know.
        if id.hash_algorithm.parameters.as_ref().is_some_and(|p| p.tag() != Tag::Null || !p.value().is_empty()) {
            return false;
        }
        id.issuer_name_hash.as_bytes() == h.hash(&self.issuer_name)
            && id.issuer_key_hash.as_bytes() == h.hash(&self.issuer_key)
    }

    /// Sign a response. `statuses` holds one status per certificate of `req`, in order;
    /// responses are valid from `now` until `now + validity`.
    pub fn respond(
        &self,
        req: &ParsedRequest,
        statuses: &[Status],
        now: OffsetDateTime,
        validity: time::Duration,
    ) -> Result<Vec<u8>> {
        if statuses.len() != req.certs.len() {
            return Err(Error::Policy("one status per certificate".into()));
        }
        let this_update = gen_time(now)?;
        let next_update = gen_time(now + validity)?;
        let mut responses = Vec::with_capacity(statuses.len());
        for (id, st) in req.certs.iter().zip(statuses) {
            let cert_status = match st {
                // good [0] IMPLICIT NULL
                Status::Good => context(0, false, vec![])?,
                // revoked [1] IMPLICIT RevokedInfo ::= SEQUENCE {
                //     revocationTime GeneralizedTime, revocationReason [0] EXPLICIT CRLReason OPTIONAL }
                Status::Revoked { at, reason } => {
                    let mut v = gen_time(*at)?.to_der().map_err(x509)?;
                    if let Some(r) = reason {
                        v.extend([0xa0, 0x03, 0x0a, 0x01, *r]);
                    }
                    context(1, true, v)?
                }
                // unknown [2] IMPLICIT NULL
                Status::Unknown => context(2, false, vec![])?,
            };
            responses.push(SingleResponse {
                cert_id: id.clone(),
                cert_status,
                this_update,
                next_update: Some(next_update),
                single_extensions: None,
            });
        }
        let data = ResponseData {
            // byKey [2] EXPLICIT KeyHash (OCTET STRING)
            responder_id: context(
                2,
                true,
                OctetString::new(self.key_hash.clone()).map_err(x509)?.to_der().map_err(x509)?,
            )?,
            produced_at: this_update,
            responses,
            response_extensions: req.nonce.clone().map(|n| vec![n]),
        };
        let tbs = data.to_der().map_err(x509)?;
        let signature = self.key.sign_message(&tbs)?;
        let basic = BasicOcspResponse {
            tbs_response_data: data,
            signature_algorithm: self.alg.signature_alg(),
            signature: BitString::from_bytes(&signature).map_err(x509)?,
            certs: Some(vec![self.cert.clone()]),
        };
        let resp = OcspResponse {
            response_status: Any::new(Tag::Enumerated, vec![0u8]).map_err(x509)?,
            response_bytes: Some(ResponseBytes {
                response_type: OID_BASIC,
                response: OctetString::new(basic.to_der().map_err(x509)?).map_err(x509)?,
            }),
        };
        resp.to_der().map_err(x509)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ca::{CaUrls, CertificateAuthority, Subject, create_root};
    use crate::{KeyAlgorithm, KeyPair};

    struct Setup {
        responder: Responder,
        int: CertificateAuthority,
        root_der: Vec<u8>,
    }

    fn setup(alg: KeyAlgorithm) -> Setup {
        let (root_key, root) = create_root(&Subject::cn("Test Root"), KeyAlgorithm::EcdsaP256, None).unwrap();
        let root_ca = CertificateAuthority::new(&root.pem, root_key).unwrap();
        let int_key = KeyAlgorithm::EcdsaP384.generate().unwrap();
        let int_copy = crate::keys::load_pkcs8_der(&int_key.serialize_der()).unwrap();
        let csr = crate::csr::parse_csr(
            crate::ca::create_ca_csr(&Subject::cn("Test Intermediate"), &CaKey::from(int_copy)).unwrap().as_bytes(),
        )
        .unwrap();
        let int_cert = root_ca.sign_intermediate(&csr, &Default::default()).unwrap();
        let int = CertificateAuthority::new(&int_cert.pem, int_key).unwrap();
        let key: KeyPair = alg.generate().unwrap();
        let cert = int
            .issue_ocsp_signing(&Subject::cn("Test OCSP"), &key.subject_public_key_info(), 365, &CaUrls::default())
            .unwrap();
        let responder = Responder::new(key.into(), &cert.der, int.cert_der()).unwrap();
        Setup { responder, int, root_der: root.der }
    }

    fn cert_id(s: &Setup, hash: HashAlg, oid: ObjectIdentifier, serial: &[u8]) -> CertId {
        let issuer = Certificate::from_der(s.int.cert_der()).unwrap();
        let tbs = issuer.tbs_certificate();
        CertId {
            hash_algorithm: AlgorithmIdentifierOwned { oid, parameters: None },
            issuer_name_hash: OctetString::new(hash.hash(&tbs.subject().to_der().unwrap())).unwrap(),
            issuer_key_hash: OctetString::new(hash.hash(tbs.subject_public_key_info().subject_public_key.raw_bytes()))
                .unwrap(),
            serial_number: Int::new(serial).unwrap(),
        }
    }

    fn request(ids: Vec<CertId>, nonce: Option<&[u8]>) -> Vec<u8> {
        OcspRequest {
            tbs_request: TbsRequest {
                version: 0,
                requestor_name: None,
                request_list: ids
                    .into_iter()
                    .map(|req_cert| Request { req_cert, single_request_extensions: None })
                    .collect(),
                request_extensions: nonce.map(|n| {
                    vec![x509_cert::ext::Extension {
                        extn_id: OID_NONCE,
                        critical: false,
                        extn_value: OctetString::new(OctetString::new(n).unwrap().to_der().unwrap()).unwrap(),
                    }]
                }),
            },
            optional_signature: None,
        }
        .to_der()
        .unwrap()
    }

    fn basic(resp: &[u8]) -> BasicOcspResponse {
        let r = OcspResponse::from_der(resp).unwrap();
        assert_eq!(r.to_der().unwrap(), resp, "the response is DER");
        assert_eq!(r.response_status.value(), [0]);
        let rb = r.response_bytes.unwrap();
        assert_eq!(rb.response_type, OID_BASIC);
        BasicOcspResponse::from_der(rb.response.as_bytes()).unwrap()
    }

    #[test]
    fn answers_each_status_for_each_key_type() {
        for alg in [KeyAlgorithm::EcdsaP256, KeyAlgorithm::EcdsaP384, KeyAlgorithm::Rsa2048] {
            let s = setup(alg);
            let ids = vec![
                cert_id(&s, HashAlg::Sha1, OID_SHA1, &[0x01, 0x02]),
                cert_id(&s, HashAlg::Sha256, OID_SHA256, &[0x03]),
                cert_id(&s, HashAlg::Sha1, OID_SHA1, &[0x04]),
            ];
            let req = parse_request(&request(ids.clone(), Some(&[7; 16]))).unwrap();
            assert!(req.has_nonce());
            assert!(req.certs.iter().all(|id| s.responder.is_ours(id)));
            let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
            let revoked_at = OffsetDateTime::from_unix_timestamp(1_799_000_000).unwrap();
            let statuses = [Status::Good, Status::Revoked { at: revoked_at, reason: Some(1) }, Status::Unknown];
            let der = s.responder.respond(&req, &statuses, now, time::Duration::hours(4)).unwrap();
            let b = basic(&der);
            let data = &b.tbs_response_data;
            assert_eq!(data.responses.len(), 3);
            assert_eq!(
                data.responses[0].cert_status.tag(),
                Tag::ContextSpecific { constructed: false, number: TagNumber(0) }
            );
            assert_eq!(
                data.responses[1].cert_status.tag(),
                Tag::ContextSpecific { constructed: true, number: TagNumber(1) }
            );
            assert_eq!(
                data.responses[2].cert_status.tag(),
                Tag::ContextSpecific { constructed: false, number: TagNumber(2) }
            );
            assert_eq!(data.responses[0].cert_id, ids[0]);
            assert_eq!(data.responses[0].this_update.to_unix_duration().as_secs(), 1_800_000_000);
            assert_eq!(data.responses[0].next_update.unwrap().to_unix_duration().as_secs(), 1_800_000_000 + 4 * 3600);
            assert_eq!(data.response_extensions.as_ref().unwrap()[0].extn_id, OID_NONCE);
            assert_eq!(b.certs.as_ref().unwrap().len(), 1);
            let verify_alg: &dyn aws_lc_rs::signature::VerificationAlgorithm = match alg {
                KeyAlgorithm::EcdsaP256 => &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1,
                KeyAlgorithm::EcdsaP384 => &aws_lc_rs::signature::ECDSA_P384_SHA384_ASN1,
                _ => &aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA256,
            };
            aws_lc_rs::signature::UnparsedPublicKey::new(verify_alg, s.responder.key().der_bytes())
                .verify(&data.to_der().unwrap(), b.signature.raw_bytes())
                .expect("the signature verifies");
            crate::inspect::verify_signed_by(s.int.cert_der(), &s.root_der).unwrap();
        }
    }

    #[test]
    fn other_issuers_are_not_ours() {
        let s = setup(KeyAlgorithm::EcdsaP256);
        let other = setup(KeyAlgorithm::EcdsaP256);
        assert!(!s.responder.is_ours(&cert_id(&other, HashAlg::Sha1, OID_SHA1, &[1])));
        // The right hashes under the wrong algorithm name.
        assert!(!s.responder.is_ours(&cert_id(&s, HashAlg::Sha1, OID_SHA256, &[1])));
        // MD5 is not supported.
        assert!(!s.responder.is_ours(&cert_id(
            &s,
            HashAlg::Sha1,
            ObjectIdentifier::new_unwrap("1.2.840.113549.2.5"),
            &[1]
        )));
    }

    #[test]
    fn serials() {
        let s = setup(KeyAlgorithm::EcdsaP256);
        let id = cert_id(&s, HashAlg::Sha1, OID_SHA1, &[0x00, 0x8a, 0x01]);
        assert_eq!(id.serial_hex().as_deref(), Some("8a01"));
        assert_eq!(id.serial_bytes(), [0x8a, 0x01]);
        let id = cert_id(&s, HashAlg::Sha1, OID_SHA1, &[0x0a, 0x01]);
        assert_eq!(id.serial_hex().as_deref(), Some("a01"));
    }

    #[test]
    fn refusals() {
        let s = setup(KeyAlgorithm::EcdsaP256);
        let id = || cert_id(&s, HashAlg::Sha1, OID_SHA1, &[1]);
        assert!(parse_request(b"not a request").is_err());
        assert!(parse_request(&vec![0x30; MAX_REQUEST + 1]).is_err());
        assert!(parse_request(&request(vec![], None)).is_err(), "no certificates");
        assert!(parse_request(&request((0..=MAX_CERTS).map(|_| id()).collect(), None)).is_err(), "too many");
        assert!(parse_request(&request(vec![id()], Some(&[1; 80]))).is_err(), "nonce too long");
        // An explicit default version is not DER.
        let mut req = OcspRequest::from_der(&request(vec![id()], None)).unwrap();
        let der = req.to_der().unwrap();
        let mut explicit = der.clone();
        // Insert [0] EXPLICIT INTEGER 0 at the start of TBSRequest: outer SEQ, then TBSRequest SEQ.
        explicit.splice(4..4, [0xa0, 0x03, 0x02, 0x01, 0x00]);
        explicit[1] += 5;
        explicit[3] += 5;
        assert!(parse_request(&explicit).is_err(), "explicit default version");
        req.tbs_request.version = 1;
        assert!(parse_request(&req.to_der().unwrap()).is_err(), "version 2");
        req.tbs_request.version = 0;
        req.tbs_request.request_extensions = Some(vec![x509_cert::ext::Extension {
            extn_id: ObjectIdentifier::new_unwrap("1.2.3.4"),
            critical: true,
            extn_value: OctetString::new(vec![5]).unwrap(),
        }]);
        assert!(parse_request(&req.to_der().unwrap()).is_err(), "critical extension");
        req.tbs_request.request_extensions.as_mut().unwrap()[0].critical = false;
        assert!(parse_request(&req.to_der().unwrap()).is_ok(), "non-critical extensions are ignored");
        assert_eq!(error_response(ErrorStatus::MalformedRequest), [0x30, 0x03, 0x0a, 0x01, 0x01]);
    }

    #[test]
    fn refuses_a_certificate_without_the_eku() {
        let s = setup(KeyAlgorithm::EcdsaP256);
        let key = KeyAlgorithm::EcdsaP256.generate().unwrap();
        let tsa = s
            .int
            .issue_timestamping(&Subject::cn("TSA"), &key.subject_public_key_info(), 30, &CaUrls::default())
            .unwrap();
        let err = Responder::new(key.into(), &tsa.der, s.int.cert_der()).unwrap_err();
        assert!(err.to_string().contains("OCSPSigning"), "{err}");
        let other = KeyAlgorithm::EcdsaP256.generate().unwrap();
        let err = Responder::new(other.into(), s.responder.cert_der(), s.int.cert_der()).unwrap_err();
        assert!(err.to_string().contains("not for this key"), "{err}");
    }

    #[test]
    fn issue_leaf_refuses_ocsp_signing() {
        let s = setup(KeyAlgorithm::EcdsaP256);
        let key = KeyAlgorithm::EcdsaP256.generate().unwrap();
        let req = crate::LeafRequest {
            profile: crate::Profile::OcspSigning,
            subject: Subject::cn("x"),
            sans: vec![],
            days: 30,
            client_auth: false,
        };
        assert!(s.int.issue_leaf_with_key(&req, &key, &CaUrls::default()).is_err());
    }

    /// `openssl ocsp -reqout | respond | openssl ocsp -respin -verify`, when openssl is on PATH.
    #[test]
    fn openssl_verifies_the_response() {
        use rand::RngCore;
        use std::process::Command;
        if !Command::new("openssl").arg("version").output().is_ok_and(|o| o.status.success()) {
            eprintln!("openssl not found; skipping");
            return;
        }
        let mut tmp = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut tmp);
        let dir = std::env::temp_dir().join(format!("notario-ocsp-{}", hex::encode(tmp)));
        std::fs::create_dir_all(&dir).unwrap();
        let run = |args: &[&str]| {
            let o = Command::new("openssl").args(args).current_dir(&dir).output().unwrap();
            assert!(o.status.success(), "openssl {args:?}: {}", String::from_utf8_lossy(&o.stderr));
            String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr)
        };
        for alg in [KeyAlgorithm::EcdsaP256, KeyAlgorithm::Rsa2048] {
            let s = setup(alg);
            let leaf_key = KeyAlgorithm::EcdsaP256.generate().unwrap();
            let leaf = s
                .int
                .issue_leaf_with_key(
                    &crate::LeafRequest {
                        profile: crate::Profile::TlsServer,
                        subject: Subject::cn("ocsp.lan"),
                        sans: crate::names::parse_sans(["ocsp.lan"]).unwrap(),
                        days: 30,
                        client_auth: false,
                    },
                    &leaf_key,
                    &CaUrls::default(),
                )
                .unwrap();
            std::fs::write(dir.join("root.pem"), crate::export::cert_pem(&s.root_der)).unwrap();
            std::fs::write(dir.join("int.pem"), crate::export::cert_pem(s.int.cert_der())).unwrap();
            std::fs::write(dir.join("leaf.pem"), &leaf.pem).unwrap();
            for (statuses, want) in [
                (Status::Good, "Cert Status: good"),
                (Status::Revoked { at: OffsetDateTime::now_utc(), reason: Some(1) }, "Cert Status: revoked"),
            ] {
                run(&["ocsp", "-issuer", "int.pem", "-cert", "leaf.pem", "-reqout", "req.der"]);
                let req = parse_request(&std::fs::read(dir.join("req.der")).unwrap()).unwrap();
                assert!(req.has_nonce(), "openssl sends a nonce by default");
                assert!(s.responder.is_ours(&req.certs[0]));
                assert_eq!(req.certs[0].serial_hex().unwrap(), leaf.info.serial);
                let resp = s
                    .responder
                    .respond(&req, &[statuses], OffsetDateTime::now_utc(), time::Duration::hours(4))
                    .unwrap();
                std::fs::write(dir.join("resp.der"), resp).unwrap();
                // Against the saved request, so openssl checks the echoed nonce.
                let out = run(&[
                    "ocsp",
                    "-reqin",
                    "req.der",
                    "-respin",
                    "resp.der",
                    "-CAfile",
                    "root.pem",
                    "-verify_other",
                    "int.pem",
                    "-resp_text",
                ]);
                assert!(out.contains("Response verify OK"), "{out}");
                assert!(out.contains(want), "{out}");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
