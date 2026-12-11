//! Root creation, intermediate signing and leaf issuance.

use crate::csr::ParsedCsr;
use crate::der;
use crate::inspect::{self, CertInfo};
use crate::keys::KeyAlgorithm;
use crate::names::San;
use crate::profiles::{INTERMEDIATE_DAYS, Profile, ROOT_DAYS};
use crate::signing::CaKey;
use crate::{Error, Result};
use rand::RngCore;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, CidrSubnet, CrlDistributionPoint,
    CrlIssuingDistributionPoint, CrlScope, CustomExtension, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
    GeneralSubtree, IsCa, Issuer, KeyPair, KeyUsagePurpose, NameConstraints, PublicKeyData, RevocationReason,
    RevokedCertParams, SerialNumber, SubjectPublicKeyInfo,
};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use time::{Duration, OffsetDateTime};

/// Clock-skew allowance applied to `notBefore`.
const BACKDATE: Duration = Duration::minutes(5);

/// Subject distinguished name fields we support.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subject {
    pub common_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organizational_unit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
}

impl Subject {
    pub fn cn(cn: impl Into<String>) -> Self {
        Subject { common_name: cn.into(), ..Default::default() }
    }

    fn to_dn(&self) -> DistinguishedName {
        let mut dn = DistinguishedName::new();
        let nonempty = |o: &Option<String>| o.as_ref().filter(|s| !s.trim().is_empty()).cloned();
        if let Some(c) = nonempty(&self.country) {
            dn.push(DnType::CountryName, c);
        }
        if let Some(o) = nonempty(&self.organization) {
            dn.push(DnType::OrganizationName, o);
        }
        if let Some(ou) = nonempty(&self.organizational_unit) {
            dn.push(DnType::OrganizationalUnitName, ou);
        }
        dn.push(DnType::CommonName, self.common_name.clone());
        dn
    }
}

/// URLs embedded in issued leaf certificates.
#[derive(Debug, Clone, Default)]
pub struct CaUrls {
    /// Where the issuing (intermediate) certificate can be downloaded (AIA caIssuers).
    pub issuer_cert_url: Option<String>,
    /// Where the CRL can be downloaded (CRL distribution point).
    pub crl_url: Option<String>,
    /// The OCSP responder (AIA id-ad-ocsp), when this server runs one.
    pub ocsp_url: Option<String>,
}

impl CaUrls {
    /// The CRL distribution point and AIA extensions for these URLs. `with_ocsp` is false for
    /// the OCSP responder's own certificate, which clients don't check.
    fn apply(&self, params: &mut CertificateParams, with_ocsp: bool) {
        if let Some(crl) = &self.crl_url {
            params.crl_distribution_points = vec![CrlDistributionPoint { uris: vec![crl.clone()] }];
        }
        let issuers: Vec<String> = self.issuer_cert_url.iter().cloned().collect();
        let ocsp: Vec<String> = if with_ocsp { self.ocsp_url.iter().cloned().collect() } else { vec![] };
        if !issuers.is_empty() || !ocsp.is_empty() {
            params
                .custom_extensions
                .push(CustomExtension::from_oid_content(der::OID_AIA, der::authority_info_access(&issuers, &ocsp)));
        }
    }
}

/// A request for a leaf certificate.
#[derive(Debug, Clone)]
pub struct LeafRequest {
    pub profile: Profile,
    pub subject: Subject,
    pub sans: Vec<San>,
    pub days: u32,
    /// Also add the clientAuth EKU to a tls-server certificate.
    pub client_auth: bool,
}

/// Options for signing an intermediate CA.
#[derive(Debug, Clone)]
pub struct IntermediateOptions {
    pub days: u32,
    /// Permitted DNS subtrees (e.g. "lan", "internal"). Empty = no DNS constraint.
    pub permitted_dns: Vec<String>,
    /// Permitted IP subnets. Empty = no IP constraint.
    pub permitted_ips: Vec<(IpAddr, u8)>,
}

impl Default for IntermediateOptions {
    fn default() -> Self {
        IntermediateOptions { days: INTERMEDIATE_DAYS, permitted_dns: vec![], permitted_ips: vec![] }
    }
}

/// An issued certificate.
#[derive(Debug, Clone)]
pub struct Issued {
    pub pem: String,
    pub der: Vec<u8>,
    pub info: CertInfo,
}

impl Issued {
    fn from_cert(cert: rcgen::Certificate) -> Result<Issued> {
        let der = cert.der().to_vec();
        let info = inspect::parse_der(&der)?;
        Ok(Issued { pem: cert.pem(), der, info })
    }
}

/// An entry in a CRL.
#[derive(Debug, Clone)]
pub struct RevokedEntry {
    pub serial: Vec<u8>,
    pub revoked_at: OffsetDateTime,
    pub reason: Option<RevocationReason>,
    /// When the key is known or suspected to have been compromised (the invalidityDate entry
    /// extension, RFC 5280 section 5.3.2).
    pub invalidity_date: Option<OffsetDateTime>,
}

pub fn random_serial() -> SerialNumber {
    let mut b = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut b);
    // Positive, and keep the full 16 bytes significant.
    b[0] = (b[0] & 0x7f) | 0x40;
    SerialNumber::from_slice(&b)
}

fn validity(params: &mut CertificateParams, days: u32) {
    let now = OffsetDateTime::now_utc();
    params.not_before = now - BACKDATE;
    params.not_after = now + Duration::days(days as i64);
}

fn spki_is_rsa(spki_der: &[u8]) -> bool {
    use x509_parser::prelude::FromDer;
    x509_parser::x509::SubjectPublicKeyInfo::from_der(spki_der)
        .map(|(_, s)| s.algorithm.algorithm.to_id_string() == "1.2.840.113549.1.1.1")
        .unwrap_or(false)
}

/// Create a self-signed root CA. Returns the key and certificate.
pub fn create_root(subject: &Subject, alg: KeyAlgorithm, days: Option<u32>) -> Result<(KeyPair, Issued)> {
    let key = alg.generate()?;
    let mut params = CertificateParams::default();
    params.distinguished_name = subject.to_dn();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
    params.serial_number = Some(random_serial());
    validity(&mut params, days.unwrap_or(ROOT_DAYS));
    let cert = params.self_signed(&key)?;
    Ok((key, Issued::from_cert(cert)?))
}

/// Create a CSR for an intermediate CA (generated on the server; signed offline by the root).
/// The key may be in memory or on a token.
pub fn create_ca_csr(subject: &Subject, key: &CaKey) -> Result<String> {
    let mut params = CertificateParams::default();
    params.distinguished_name = subject.to_dn();
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
    Ok(params.serialize_request(key).map_err(|e| key.explain(e))?.pem()?)
}

/// A CA certificate together with its signing key.
pub struct CertificateAuthority {
    cert_pem: String,
    cert_der: Vec<u8>,
    key: CaKey,
    info: CertInfo,
}

impl CertificateAuthority {
    /// Load a CA from its certificate PEM and signing key. Fails if they don't match.
    pub fn new(cert_pem: &str, key: impl Into<CaKey>) -> Result<Self> {
        let key = key.into();
        let p = pem::parse(cert_pem)?;
        let cert_der = p.contents().to_vec();
        let info = inspect::parse_der(&cert_der)?;
        if !info.is_ca {
            return Err(Error::Chain(format!("'{}' is not a CA certificate", info.subject)));
        }
        let cert_spki = inspect::spki_der(&cert_der)?;
        if cert_spki != key.subject_public_key_info() {
            return Err(Error::Key("private key does not match the CA certificate".into()));
        }
        Ok(CertificateAuthority { cert_pem: pem::encode(&p), cert_der, key, info })
    }

    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }
    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }
    pub fn info(&self) -> &CertInfo {
        &self.info
    }
    pub fn key(&self) -> &CaKey {
        &self.key
    }

    fn issuer(&self) -> Result<Issuer<'static, &CaKey>> {
        Ok(Issuer::from_ca_cert_der(&self.cert_der.as_slice().into(), &self.key)?)
    }

    /// Sign with this CA's key and explain token failures.
    fn signed<T>(&self, r: std::result::Result<T, rcgen::Error>) -> Result<T> {
        r.map_err(|e| self.key.explain(e))
    }

    fn clamp_days(&self, days: u32) -> u32 {
        // Never outlive the issuing CA.
        let remaining = (self.info.not_after - OffsetDateTime::now_utc()).whole_days().max(1) as u32;
        days.min(remaining)
    }

    /// Sign an intermediate CA CSR (root operation).
    pub fn sign_intermediate(&self, csr: &ParsedCsr, opts: &IntermediateOptions) -> Result<Issued> {
        let mut params = CertificateParams::default();
        params.distinguished_name = csr.subject.to_dn();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages =
            vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
        params.use_authority_key_identifier_extension = true;
        params.serial_number = Some(random_serial());
        if !opts.permitted_dns.is_empty() || !opts.permitted_ips.is_empty() {
            let mut permitted = Vec::new();
            for d in &opts.permitted_dns {
                permitted.push(GeneralSubtree::DnsName(d.trim_start_matches('.').to_string()));
            }
            for (ip, prefix) in &opts.permitted_ips {
                permitted.push(GeneralSubtree::IpAddress(CidrSubnet::from_addr_prefix(*ip, *prefix)));
            }
            params.name_constraints =
                Some(NameConstraints { permitted_subtrees: permitted, excluded_subtrees: vec![] });
        }
        validity(&mut params, self.clamp_days(opts.days));
        let pk = SubjectPublicKeyInfo::from_der(&csr.spki_der)?;
        let cert = self.signed(params.signed_by(&pk, &self.issuer()?))?;
        Issued::from_cert(cert)
    }

    /// Issue a leaf certificate for the given public key (SubjectPublicKeyInfo DER).
    pub fn issue_leaf(&self, req: &LeafRequest, spki_der: &[u8], urls: &CaUrls) -> Result<Issued> {
        let profile = req.profile;
        if profile == Profile::Timestamping {
            return Err(Error::Policy("timestamping certificates are issued only by `notario-server tsa init`".into()));
        }
        if profile == Profile::OcspSigning {
            return Err(Error::Policy(
                "OCSP signing certificates are issued only by `notario-server ocsp init`".into(),
            ));
        }
        if req.days == 0 || req.days > profile.max_days() {
            return Err(Error::Policy(format!(
                "validity must be between 1 and {} days for {profile}",
                profile.max_days()
            )));
        }
        let mut sans = req.sans.clone();
        let mut subject = req.subject.clone();
        if profile.requires_san() {
            // Browsers ignore the CN; make sure a DNS-looking CN is also a SAN.
            if !subject.common_name.trim().is_empty()
                && let Ok(s) = San::parse(&subject.common_name)
                && !sans.contains(&s)
            {
                sans.insert(0, s);
            }
            if sans.is_empty() {
                return Err(Error::Policy("a TLS server certificate needs at least one DNS name or IP".into()));
            }
            if subject.common_name.trim().is_empty() {
                subject.common_name = sans[0].value();
            }
        }
        if subject.common_name.trim().is_empty() {
            return Err(Error::Policy("common name is required".into()));
        }
        if profile == Profile::CodeSigning && !sans.is_empty() {
            return Err(Error::Policy("code-signing certificates do not take DNS/IP names".into()));
        }

        let is_rsa = spki_is_rsa(spki_der);
        let mut params = CertificateParams::default();
        params.distinguished_name = subject.to_dn();
        params.subject_alt_names = sans.iter().map(San::to_rcgen).collect::<Result<_>>()?;
        params.is_ca = IsCa::ExplicitNoCa;
        params.use_authority_key_identifier_extension = true;
        params.serial_number = Some(random_serial());
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        match profile {
            Profile::TlsServer => {
                if is_rsa {
                    params.key_usages.push(KeyUsagePurpose::KeyEncipherment);
                }
                params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
                if req.client_auth {
                    params.extended_key_usages.push(ExtendedKeyUsagePurpose::ClientAuth);
                }
            }
            Profile::TlsClient => {
                if is_rsa {
                    params.key_usages.push(KeyUsagePurpose::KeyEncipherment);
                }
                params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
            }
            Profile::CodeSigning => {
                params.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];
            }
            Profile::Timestamping | Profile::OcspSigning => unreachable!("refused above"),
        }
        urls.apply(&mut params, true);
        validity(&mut params, self.clamp_days(req.days));
        let pk = SubjectPublicKeyInfo::from_der(spki_der)?;
        let cert = self.signed(params.signed_by(&pk, &self.issuer()?))?;
        Issued::from_cert(cert)
    }

    /// Issue the timestamp authority's certificate (RFC 3161, section 2.3): digitalSignature,
    /// and `timeStamping` as the only extended key usage, marked critical. rcgen writes the
    /// EKU extension non-critical, so it is added here as a custom extension.
    pub fn issue_timestamping(&self, subject: &Subject, spki_der: &[u8], days: u32, urls: &CaUrls) -> Result<Issued> {
        let profile = Profile::Timestamping;
        if days == 0 || days > profile.max_days() {
            return Err(Error::Policy(format!(
                "validity must be between 1 and {} days for {profile}",
                profile.max_days()
            )));
        }
        if subject.common_name.trim().is_empty() {
            return Err(Error::Policy("common name is required".into()));
        }
        let mut params = CertificateParams::default();
        params.distinguished_name = subject.to_dn();
        params.is_ca = IsCa::ExplicitNoCa;
        params.use_authority_key_identifier_extension = true;
        params.serial_number = Some(random_serial());
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let mut eku = CustomExtension::from_oid_content(der::OID_EKU, der::seq(&[der::oid(der::OID_TIME_STAMPING)]));
        eku.set_criticality(true);
        params.custom_extensions.push(eku);
        urls.apply(&mut params, true);
        validity(&mut params, self.clamp_days(days));
        let pk = SubjectPublicKeyInfo::from_der(spki_der)?;
        let cert = self.signed(params.signed_by(&pk, &self.issuer()?))?;
        Issued::from_cert(cert)
    }

    /// Issue the OCSP responder's delegated certificate (RFC 6960, section 4.2.2.2):
    /// digitalSignature, the EKU OCSPSigning and id-pkix-ocsp-nocheck. It carries no OCSP URL:
    /// with nocheck, clients never ask about it.
    pub fn issue_ocsp_signing(&self, subject: &Subject, spki_der: &[u8], days: u32, urls: &CaUrls) -> Result<Issued> {
        let profile = Profile::OcspSigning;
        if days == 0 || days > profile.max_days() {
            return Err(Error::Policy(format!(
                "validity must be between 1 and {} days for {profile}",
                profile.max_days()
            )));
        }
        if subject.common_name.trim().is_empty() {
            return Err(Error::Policy("common name is required".into()));
        }
        let mut params = CertificateParams::default();
        params.distinguished_name = subject.to_dn();
        params.is_ca = IsCa::ExplicitNoCa;
        params.use_authority_key_identifier_extension = true;
        params.serial_number = Some(random_serial());
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::OcspSigning];
        params.custom_extensions.push(CustomExtension::from_oid_content(der::OID_OCSP_NOCHECK, vec![0x05, 0x00]));
        urls.apply(&mut params, false);
        validity(&mut params, self.clamp_days(days));
        let pk = SubjectPublicKeyInfo::from_der(spki_der)?;
        let cert = self.signed(params.signed_by(&pk, &self.issuer()?))?;
        Issued::from_cert(cert)
    }

    /// Issue a leaf certificate for a freshly generated key pair.
    pub fn issue_leaf_with_key(&self, req: &LeafRequest, key: &KeyPair, urls: &CaUrls) -> Result<Issued> {
        self.issue_leaf(req, &key.subject_public_key_info(), urls)
    }

    /// Produce a signed CRL (DER).
    ///
    /// With `idp_urls`, the CRL carries an Issuing Distribution Point with those URIs and
    /// `onlyContainsUserCerts` (the intermediate's CRL, which lists only leaves). Every CRL
    /// distribution point URI of a certificate the CRL covers must be among them (RFC 5280,
    /// section 6.3.3), or strict clients won't use the CRL for that certificate. The root's CRL,
    /// which lists intermediates, passes none.
    pub fn crl(
        &self,
        revoked: &[RevokedEntry],
        crl_number: u64,
        this_update: OffsetDateTime,
        next_update: OffsetDateTime,
        idp_urls: &[String],
    ) -> Result<Vec<u8>> {
        let params = CertificateRevocationListParams {
            this_update,
            next_update,
            crl_number: SerialNumber::from(crl_number),
            issuing_distribution_point: (!idp_urls.is_empty()).then(|| CrlIssuingDistributionPoint {
                distribution_point: CrlDistributionPoint { uris: idp_urls.to_vec() },
                scope: Some(CrlScope::UserCertsOnly),
            }),
            revoked_certs: revoked
                .iter()
                .map(|r| RevokedCertParams {
                    serial_number: SerialNumber::from_slice(&r.serial),
                    revocation_time: r.revoked_at,
                    reason_code: r.reason,
                    invalidity_date: r.invalidity_date,
                })
                .collect(),
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        };
        let crl = self.signed(params.signed_by(&self.issuer()?))?;
        Ok(crl.der().to_vec())
    }
}

/// Parse a revocation reason name.
pub fn parse_reason(s: &str) -> Option<RevocationReason> {
    Some(match s.to_ascii_lowercase().replace(['-', '_', ' '], "").as_str() {
        "unspecified" | "" => RevocationReason::Unspecified,
        "keycompromise" => RevocationReason::KeyCompromise,
        "cacompromise" => RevocationReason::CaCompromise,
        "affiliationchanged" => RevocationReason::AffiliationChanged,
        "superseded" => RevocationReason::Superseded,
        "cessationofoperation" => RevocationReason::CessationOfOperation,
        "certificatehold" => RevocationReason::CertificateHold,
        "privilegewithdrawn" => RevocationReason::PrivilegeWithdrawn,
        _ => return None,
    })
}

pub const REVOCATION_REASONS: &[&str] = &[
    "unspecified",
    "key-compromise",
    "superseded",
    "cessation-of-operation",
    "affiliation-changed",
    "privilege-withdrawn",
];
