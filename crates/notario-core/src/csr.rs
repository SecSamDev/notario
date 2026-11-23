//! CSR parsing. We only take the subject, the public key and the requested SANs from a
//! CSR; every other extension is decided by the CA profile.

use crate::ca::Subject;
use crate::names::San;
use crate::{Error, Result};
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::FromDer;
use x509_parser::x509::X509Name;

#[derive(Debug, Clone)]
pub struct ParsedCsr {
    pub subject: Subject,
    pub sans: Vec<San>,
    /// SubjectPublicKeyInfo DER.
    pub spki_der: Vec<u8>,
    pub requests_ca: bool,
}

pub(crate) fn subject_from_name(name: &X509Name<'_>) -> Subject {
    let first = |it: &mut dyn Iterator<Item = &x509_parser::x509::AttributeTypeAndValue<'_>>| {
        it.next().and_then(|a| a.as_str().ok()).map(|s| s.to_string())
    };
    Subject {
        common_name: first(&mut name.iter_common_name()).unwrap_or_default(),
        organization: first(&mut name.iter_organization()),
        organizational_unit: first(&mut name.iter_organizational_unit()),
        country: first(&mut name.iter_country()),
    }
}

/// Parse a CSR from PEM ("CERTIFICATE REQUEST" / "NEW CERTIFICATE REQUEST") or raw DER.
pub fn parse_csr(input: &[u8]) -> Result<ParsedCsr> {
    let der = if input.starts_with(b"-----") || input.iter().take(64).any(|b| *b == b'-') {
        let text = std::str::from_utf8(input).map_err(|_| Error::Csr("CSR is not valid UTF-8 PEM".into()))?;
        let p = pem::parse(text.trim())?;
        if !p.tag().contains("CERTIFICATE REQUEST") {
            return Err(Error::Csr(format!("expected a CERTIFICATE REQUEST, got '{}'", p.tag())));
        }
        p.into_contents()
    } else {
        input.to_vec()
    };
    parse_csr_der(&der)
}

pub fn parse_csr_der(der: &[u8]) -> Result<ParsedCsr> {
    let (_, csr) = X509CertificationRequest::from_der(der).map_err(|e| Error::Csr(format!("cannot parse CSR: {e}")))?;
    csr.verify_signature().map_err(|_| Error::Csr("CSR signature is invalid".into()))?;
    let info = &csr.certification_request_info;
    let subject = subject_from_name(&info.subject);
    let mut sans = Vec::new();
    let mut requests_ca = false;
    if let Some(exts) = csr.requested_extensions() {
        for ext in exts {
            match ext {
                ParsedExtension::SubjectAlternativeName(san) => {
                    for gn in &san.general_names {
                        let s = match gn {
                            GeneralName::DNSName(d) => San::parse(d)?,
                            GeneralName::IPAddress(b) => match b.len() {
                                4 => San::Ip(std::net::IpAddr::from(<[u8; 4]>::try_from(*b).unwrap())),
                                16 => San::Ip(std::net::IpAddr::from(<[u8; 16]>::try_from(*b).unwrap())),
                                _ => return Err(Error::Csr("malformed IP SAN".into())),
                            },
                            // Other name types (email, URI) are ignored.
                            _ => continue,
                        };
                        if !sans.contains(&s) {
                            sans.push(s);
                        }
                    }
                }
                ParsedExtension::BasicConstraints(bc) => requests_ca = bc.ca,
                _ => {}
            }
        }
    }
    Ok(ParsedCsr { subject, sans, spki_der: info.subject_pki.raw.to_vec(), requests_ca })
}
