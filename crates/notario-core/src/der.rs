//! Tiny DER encoder for the few extensions rcgen does not build for us.

fn len(n: usize, out: &mut Vec<u8>) {
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let bytes = n.to_be_bytes();
        let first = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len() - 1);
        let b = &bytes[first..];
        out.push(0x80 | b.len() as u8);
        out.extend_from_slice(b);
    }
}

pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    len(content.len(), &mut out);
    out.extend_from_slice(content);
    out
}

pub fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

/// Encode an OID given as arcs.
pub fn oid(arcs: &[u64]) -> Vec<u8> {
    let mut body = vec![(arcs[0] * 40 + arcs[1]) as u8];
    for &arc in &arcs[2..] {
        let mut tmp = vec![(arc & 0x7f) as u8];
        let mut v = arc >> 7;
        while v > 0 {
            tmp.push(0x80 | (v & 0x7f) as u8);
            v >>= 7;
        }
        tmp.reverse();
        body.extend(tmp);
    }
    tlv(0x06, &body)
}

/// Authority Information Access extension value with OCSP and caIssuers URIs.
pub fn authority_info_access(ca_issuers: &[String], ocsp: &[String]) -> Vec<u8> {
    const CA_ISSUERS: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 48, 2];
    const OCSP: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 48, 1];
    let descs: Vec<Vec<u8>> = ocsp
        .iter()
        .map(|u| seq(&[oid(OCSP), tlv(0x86, u.as_bytes())]))
        .chain(ca_issuers.iter().map(|u| seq(&[oid(CA_ISSUERS), tlv(0x86, u.as_bytes())])))
        .collect();
    seq(&descs)
}

pub const OID_AIA: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 1, 1];
/// extKeyUsage (RFC 5280, section 4.2.1.12).
pub const OID_EKU: &[u64] = &[2, 5, 29, 37];
/// id-pkix-ocsp-nocheck (RFC 6960, section 4.2.2.2.1): clients don't check the responder's
/// own certificate for revocation.
pub const OID_OCSP_NOCHECK: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 48, 1, 5];
/// id-kp-timeStamping.
pub const OID_TIME_STAMPING: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 3, 8];

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn oid_encoding() {
        assert_eq!(oid(&[1, 2, 840, 113549]), vec![0x06, 0x06, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d]);
    }
    #[test]
    fn long_length() {
        let v = tlv(0x04, &[0u8; 300]);
        assert_eq!(&v[..4], &[0x04, 0x82, 0x01, 0x2c]);
    }
}
