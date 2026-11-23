//! Parsing and validation of subject alternative names.

use crate::{Error, Result};
use rcgen::SanType;
use std::net::IpAddr;

/// A validated SAN entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum San {
    Dns(String),
    Ip(IpAddr),
}

impl San {
    pub fn parse(raw: &str) -> Result<San> {
        let s = raw.trim().trim_end_matches('.');
        let s = s.strip_prefix("DNS:").or_else(|| s.strip_prefix("dns:")).unwrap_or(s);
        if let Some(ip) = s.strip_prefix("IP:").or_else(|| s.strip_prefix("ip:")) {
            return ip.parse::<IpAddr>().map(San::Ip).map_err(|_| Error::Policy(format!("invalid IP address '{ip}'")));
        }
        if let Ok(ip) = s.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>() {
            return Ok(San::Ip(ip));
        }
        let name = s.to_ascii_lowercase();
        validate_dns_name(&name)?;
        Ok(San::Dns(name))
    }

    pub fn to_rcgen(&self) -> Result<SanType> {
        Ok(match self {
            San::Dns(d) => SanType::DnsName(d.clone().try_into()?),
            San::Ip(ip) => SanType::IpAddress(*ip),
        })
    }

    pub fn value(&self) -> String {
        match self {
            San::Dns(d) => d.clone(),
            San::Ip(ip) => ip.to_string(),
        }
    }
}

impl std::fmt::Display for San {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            San::Dns(d) => write!(f, "DNS:{d}"),
            San::Ip(ip) => write!(f, "IP:{ip}"),
        }
    }
}

/// Validate a DNS name (optionally with a single leading wildcard label).
pub fn validate_dns_name(name: &str) -> Result<()> {
    let bad = |why: &str| Err(Error::Policy(format!("invalid DNS name '{name}': {why}")));
    if name.is_empty() {
        return bad("empty");
    }
    if name.len() > 253 {
        return bad("longer than 253 characters");
    }
    for (i, label) in name.split('.').enumerate() {
        if label == "*" {
            if i != 0 {
                return bad("wildcard is only allowed as the leftmost label");
            }
            continue;
        }
        if label.is_empty() || label.len() > 63 {
            return bad("each label must be 1-63 characters");
        }
        if label.starts_with('-') || label.ends_with('-') {
            return bad("labels cannot start or end with '-'");
        }
        if !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            return bad("only letters, digits, '-' and '_' are allowed");
        }
    }
    if name.starts_with("*.") && !name[2..].contains('.') && name[2..].len() < 2 {
        return bad("wildcard needs a parent domain");
    }
    Ok(())
}

/// Parse a list of SAN strings, removing duplicates while keeping order.
pub fn parse_sans<I, S>(items: I) -> Result<Vec<San>>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut out: Vec<San> = Vec::new();
    for item in items {
        for part in item.as_ref().split([',', ' ', '\n', '\r', '\t']) {
            if part.trim().is_empty() {
                continue;
            }
            let san = San::parse(part)?;
            if !out.contains(&san) {
                out.push(san);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_mixed() {
        let s =
            parse_sans(["wiki.lan, 10.0.0.5", "IP:fd00::1 *.apps.internal", "WIKI.lan"]).unwrap();
        assert_eq!(
            s,
            vec![
                San::Dns("wiki.lan".into()),
                San::Ip("10.0.0.5".parse().unwrap()),
                San::Ip("fd00::1".parse().unwrap()),
                San::Dns("*.apps.internal".into()),
            ]
        );
    }
    #[test]
    fn rejects_bad() {
        assert!(San::parse("foo..lan").is_err());
        assert!(San::parse("a.*.lan").is_err());
        assert!(San::parse("-x.lan").is_err());
        assert!(San::parse("bad!name.lan").is_err());
    }
}
