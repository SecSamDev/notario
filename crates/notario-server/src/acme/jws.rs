//! JWS (flattened JSON serialization) verification and JWK thumbprints, as used by ACME.

use aws_lc_rs::signature::{self, UnparsedPublicKey};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

#[derive(Debug, Deserialize)]
pub struct FlattenedJws {
    pub protected: String,
    #[serde(default)]
    pub payload: String,
    pub signature: String,
}

#[derive(Debug, Deserialize)]
pub struct Protected {
    pub alg: String,
    #[serde(default)]
    pub nonce: Option<String>,
    pub url: String,
    #[serde(default)]
    pub jwk: Option<Value>,
    #[serde(default)]
    pub kid: Option<String>,
}

pub fn b64d(s: &str) -> Result<Vec<u8>, String> {
    URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')).map_err(|_| "invalid base64url".to_string())
}

pub fn b64e(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

impl FlattenedJws {
    pub fn parse(body: &[u8]) -> Result<Self, String> {
        serde_json::from_slice(body).map_err(|e| format!("request body is not a flattened JWS: {e}"))
    }
    pub fn protected(&self) -> Result<Protected, String> {
        let raw = b64d(&self.protected)?;
        serde_json::from_slice(&raw).map_err(|e| format!("invalid JWS protected header: {e}"))
    }
    pub fn payload_bytes(&self) -> Result<Vec<u8>, String> {
        b64d(&self.payload)
    }
    pub fn signing_input(&self) -> Vec<u8> {
        format!("{}.{}", self.protected, self.payload).into_bytes()
    }
    pub fn signature_bytes(&self) -> Result<Vec<u8>, String> {
        b64d(&self.signature)
    }
}

fn field<'a>(jwk: &'a Value, name: &str) -> Result<&'a str, String> {
    jwk.get(name).and_then(Value::as_str).ok_or_else(|| format!("JWK is missing '{name}'"))
}

/// Raw public key material for a JWK, in the form ring expects.
pub enum PublicKey {
    Ec { alg: &'static signature::EcdsaVerificationAlgorithm, point: Vec<u8> },
    Rsa { n: Vec<u8>, e: Vec<u8> },
    Ed25519(Vec<u8>),
}

pub fn public_key(jwk: &Value) -> Result<PublicKey, String> {
    match field(jwk, "kty")? {
        "EC" => {
            let (alg, len): (&'static signature::EcdsaVerificationAlgorithm, usize) = match field(jwk, "crv")? {
                "P-256" => (&signature::ECDSA_P256_SHA256_FIXED, 32),
                "P-384" => (&signature::ECDSA_P384_SHA384_FIXED, 48),
                c => return Err(format!("unsupported EC curve {c}")),
            };
            let x = b64d(field(jwk, "x")?)?;
            let y = b64d(field(jwk, "y")?)?;
            if x.len() != len || y.len() != len {
                return Err("EC JWK coordinates have the wrong length".into());
            }
            let mut point = vec![0x04];
            point.extend(x);
            point.extend(y);
            Ok(PublicKey::Ec { alg, point })
        }
        "RSA" => Ok(PublicKey::Rsa { n: b64d(field(jwk, "n")?)?, e: b64d(field(jwk, "e")?)? }),
        "OKP" => match field(jwk, "crv")? {
            "Ed25519" => Ok(PublicKey::Ed25519(b64d(field(jwk, "x")?)?)),
            c => Err(format!("unsupported OKP curve {c}")),
        },
        k => Err(format!("unsupported key type {k}")),
    }
}

/// Verify a JWS signature made with the key in `jwk`.
pub fn verify(alg: &str, jwk: &Value, input: &[u8], sig: &[u8]) -> Result<(), String> {
    let key = public_key(jwk)?;
    let ok = match (alg, &key) {
        ("ES256", PublicKey::Ec { alg, point }) if std::ptr::eq(*alg, &signature::ECDSA_P256_SHA256_FIXED) => {
            UnparsedPublicKey::new(*alg, point).verify(input, sig).is_ok()
        }
        ("ES384", PublicKey::Ec { alg, point }) if std::ptr::eq(*alg, &signature::ECDSA_P384_SHA384_FIXED) => {
            UnparsedPublicKey::new(*alg, point).verify(input, sig).is_ok()
        }
        ("RS256", PublicKey::Rsa { n, e }) => signature::RsaPublicKeyComponents { n, e }
            .verify(&signature::RSA_PKCS1_2048_8192_SHA256, input, sig)
            .is_ok(),
        ("EdDSA", PublicKey::Ed25519(x)) => UnparsedPublicKey::new(&signature::ED25519, x).verify(input, sig).is_ok(),
        (a, _) => return Err(format!("algorithm {a} does not match the key or is unsupported")),
    };
    if ok { Ok(()) } else { Err("JWS signature verification failed".into()) }
}

/// RFC 7638 JWK thumbprint (SHA-256, base64url).
pub fn thumbprint(jwk: &Value) -> Result<String, String> {
    let canonical = match field(jwk, "kty")? {
        "EC" => format!(
            r#"{{"crv":"{}","kty":"EC","x":"{}","y":"{}"}}"#,
            field(jwk, "crv")?,
            field(jwk, "x")?,
            field(jwk, "y")?
        ),
        "RSA" => format!(r#"{{"e":"{}","kty":"RSA","n":"{}"}}"#, field(jwk, "e")?, field(jwk, "n")?),
        "OKP" => format!(r#"{{"crv":"{}","kty":"OKP","x":"{}"}}"#, field(jwk, "crv")?, field(jwk, "x")?),
        k => return Err(format!("unsupported key type {k}")),
    };
    Ok(b64e(&Sha256::digest(canonical.as_bytes())))
}

/// Does `jwk` describe the same public key as the certificate's SubjectPublicKeyInfo?
pub fn jwk_matches_cert(jwk: &Value, cert_der: &[u8]) -> bool {
    use x509_parser::prelude::*;
    let Ok((_, cert)) = X509Certificate::from_der(cert_der) else { return false };
    let spki = cert.public_key();
    let Ok(key) = public_key(jwk) else { return false };
    let strip = |b: &[u8]| -> Vec<u8> { b.iter().skip_while(|x| **x == 0).copied().collect() };
    match (key, spki.parsed()) {
        (PublicKey::Ec { point, .. }, Ok(x509_parser::public_key::PublicKey::EC(ec))) => ec.data() == point.as_slice(),
        (PublicKey::Rsa { n, e }, Ok(x509_parser::public_key::PublicKey::RSA(rsa))) => {
            strip(rsa.modulus) == strip(&n) && strip(rsa.exponent) == strip(&e)
        }
        (PublicKey::Ed25519(x), _) => spki.subject_public_key.data.as_ref() == x.as_slice(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7638_example_thumbprint() {
        let jwk = serde_json::json!({
            "kty": "RSA",
            "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
            "e": "AQAB",
            "alg": "RS256",
            "kid": "2011-04-29"
        });
        assert_eq!(thumbprint(&jwk).unwrap(), "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs");
    }

    #[test]
    fn es256_roundtrip() {
        use aws_lc_rs::rand::SystemRandom;
        use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap();
        let pt = kp.public_key().as_ref();
        let jwk = serde_json::json!({"kty":"EC","crv":"P-256","x":b64e(&pt[1..33]),"y":b64e(&pt[33..])});
        let sig = kp.sign(&rng, b"hello").unwrap();
        verify("ES256", &jwk, b"hello", sig.as_ref()).unwrap();
        assert!(verify("ES256", &jwk, b"hellx", sig.as_ref()).is_err());
        assert!(verify("RS256", &jwk, b"hello", sig.as_ref()).is_err());
    }
}
