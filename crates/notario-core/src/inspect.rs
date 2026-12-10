//! Certificate inspection and chain checks.

use crate::csr::subject_from_name;
use crate::{Error, Result};
use ::time::OffsetDateTime;
use serde::Serialize;
use sha2::{Digest, Sha256};
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::*;

#[derive(Debug, Clone, Serialize)]
pub struct CertInfo {
    /// Serial number as lowercase hex without separators.
    pub serial: String,
    pub subject: String,
    pub common_name: String,
    pub organization: Option<String>,
    pub issuer: String,
    #[serde(with = "::time::serde::rfc3339")]
    pub not_before: OffsetDateTime,
    #[serde(with = "::time::serde::rfc3339")]
    pub not_after: OffsetDateTime,
    pub sans: Vec<String>,
    pub is_ca: bool,
    pub ext_key_usage: Vec<String>,
    /// SHA-256 fingerprint, uppercase hex with ':' separators.
    pub sha256: String,
    pub key_type: String,
}

pub fn sha256_fingerprint(der: &[u8]) -> String {
    let d = Sha256::digest(der);
    d.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

/// SHA-1 thumbprint as Windows shows it (uppercase hex, no separators).
pub fn sha1_thumbprint(der: &[u8]) -> String {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY, der);
    hex::encode_upper(d.as_ref())
}

fn parse(der: &[u8]) -> Result<X509Certificate<'_>> {
    let (rest, cert) = X509Certificate::from_der(der).map_err(|e| Error::X509(e.to_string()))?;
    if !rest.is_empty() {
        return Err(Error::X509("trailing data after certificate".into()));
    }
    Ok(cert)
}

pub fn spki_der(cert_der: &[u8]) -> Result<Vec<u8>> {
    Ok(parse(cert_der)?.public_key().raw.to_vec())
}

fn key_type(cert: &X509Certificate<'_>) -> String {
    match cert.public_key().parsed() {
        Ok(x509_parser::public_key::PublicKey::RSA(rsa)) => format!("RSA {}", rsa.key_size()),
        Ok(x509_parser::public_key::PublicKey::EC(ec)) => match ec.key_size() {
            256 => "ECDSA P-256".into(),
            384 => "ECDSA P-384".into(),
            n => format!("ECDSA {n}"),
        },
        _ => cert.public_key().algorithm.algorithm.to_id_string(),
    }
}

/// The URIs in a certificate's CRL distribution points extension, in order, without duplicates.
pub fn crl_distribution_points(der: &[u8]) -> Result<Vec<String>> {
    let cert = parse(der)?;
    let mut out: Vec<String> = Vec::new();
    for ext in cert.extensions() {
        if let ParsedExtension::CRLDistributionPoints(cdp) = ext.parsed_extension() {
            for point in cdp.iter() {
                if let Some(DistributionPointName::FullName(names)) = &point.distribution_point {
                    for gn in names {
                        if let GeneralName::URI(u) = gn
                            && !out.iter().any(|o| o == u)
                        {
                            out.push(u.to_string());
                        }
                    }
                }
            }
        }
    }
    Ok(out)
}

pub fn parse_der(der: &[u8]) -> Result<CertInfo> {
    let cert = parse(der)?;
    let subj = subject_from_name(cert.subject());
    let mut sans = Vec::new();
    if let Ok(Some(ext)) = cert.subject_alternative_name() {
        for gn in &ext.value.general_names {
            match gn {
                GeneralName::DNSName(d) => sans.push(d.to_string()),
                GeneralName::IPAddress(b) if b.len() == 4 => {
                    sans.push(std::net::IpAddr::from(<[u8; 4]>::try_from(*b).unwrap()).to_string())
                }
                GeneralName::IPAddress(b) if b.len() == 16 => {
                    sans.push(std::net::IpAddr::from(<[u8; 16]>::try_from(*b).unwrap()).to_string())
                }
                GeneralName::RFC822Name(e) => sans.push(format!("email:{e}")),
                GeneralName::URI(u) => sans.push(format!("uri:{u}")),
                _ => {}
            }
        }
    }
    let is_ca = matches!(cert.basic_constraints(), Ok(Some(bc)) if bc.value.ca);
    let mut eku = Vec::new();
    if let Ok(Some(e)) = cert.extended_key_usage() {
        let e = e.value;
        if e.server_auth {
            eku.push("serverAuth".to_string());
        }
        if e.client_auth {
            eku.push("clientAuth".to_string());
        }
        if e.code_signing {
            eku.push("codeSigning".to_string());
        }
        if e.time_stamping {
            eku.push("timeStamping".to_string());
        }
        if e.email_protection {
            eku.push("emailProtection".to_string());
        }
    }
    let ts = |t: ASN1Time| OffsetDateTime::from_unix_timestamp(t.timestamp()).unwrap_or(OffsetDateTime::UNIX_EPOCH);
    Ok(CertInfo {
        serial: hex::encode(cert.raw_serial()).trim_start_matches("00").to_string(),
        subject: cert.subject().to_string(),
        common_name: subj.common_name,
        organization: subj.organization,
        issuer: cert.issuer().to_string(),
        not_before: ts(cert.validity().not_before),
        not_after: ts(cert.validity().not_after),
        sans,
        is_ca,
        ext_key_usage: eku,
        sha256: sha256_fingerprint(der),
        key_type: key_type(&cert),
    })
}

pub fn parse_pem(pem_str: &str) -> Result<CertInfo> {
    let p = ::pem::parse(pem_str)?;
    parse_der(p.contents())
}

/// Verify that `child_der` is signed by `issuer_der` and that the issuer is a CA.
pub fn verify_signed_by(child_der: &[u8], issuer_der: &[u8]) -> Result<()> {
    let child = parse(child_der)?;
    let issuer = parse(issuer_der)?;
    if !matches!(issuer.basic_constraints(), Ok(Some(bc)) if bc.value.ca) {
        return Err(Error::Chain("issuer is not a CA certificate".into()));
    }
    if child.issuer() != issuer.subject() {
        return Err(Error::Chain(format!(
            "issuer name mismatch: certificate says '{}', CA is '{}'",
            child.issuer(),
            issuer.subject()
        )));
    }
    child
        .verify_signature(Some(issuer.public_key()))
        .map_err(|e| Error::Chain(format!("signature does not verify: {e}")))
}

/// Split a PEM bundle into DER certificates.
pub fn pem_bundle_to_ders(bundle: &str) -> Result<Vec<Vec<u8>>> {
    let items = ::pem::parse_many(bundle)?;
    let certs: Vec<Vec<u8>> =
        items.into_iter().filter(|p| p.tag() == "CERTIFICATE").map(|p| p.into_contents()).collect();
    if certs.is_empty() {
        return Err(Error::X509("no CERTIFICATE found in PEM".into()));
    }
    Ok(certs)
}
