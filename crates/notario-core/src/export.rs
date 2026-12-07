//! Output encodings: PEM and PKCS#12.

use crate::{Error, Result};
use p12_keystore::{
    Certificate, EncryptionAlgorithm, KeyStore, KeyStoreEntry, MacAlgorithm, PrivateKey, PrivateKeyChain,
};

pub fn pem_encode(tag: &str, der: &[u8]) -> String {
    pem::encode_config(&pem::Pem::new(tag, der.to_vec()), pem::EncodeConfig::new().set_line_ending(pem::LineEnding::LF))
}

pub fn cert_pem(der: &[u8]) -> String {
    pem_encode("CERTIFICATE", der)
}

pub fn crl_pem(der: &[u8]) -> String {
    pem_encode("X509 CRL", der)
}

/// Build a PKCS#12 (PFX) file.
///
/// `chain` is leaf first, then intermediates, then (optionally) root.
/// `legacy` uses 3DES + SHA-1 MAC for very old importers (Windows Server 2016 and earlier,
/// older Java, some appliances); otherwise AES-256 + SHA-256.
pub fn pkcs12(
    key_pkcs8_der: &[u8],
    chain: &[Vec<u8>],
    password: &str,
    friendly_name: &str,
    legacy: bool,
) -> Result<Vec<u8>> {
    let key = PrivateKey::from_der(key_pkcs8_der).map_err(|e| Error::Pkcs12(e.to_string()))?;
    let certs = chain
        .iter()
        .map(|d| Certificate::from_der(d).map_err(|e| Error::Pkcs12(e.to_string())))
        .collect::<Result<Vec<_>>>()?;
    let local_key_id =
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY, &chain[0]).as_ref().to_vec();
    let mut ks = KeyStore::new();
    ks.add_entry(friendly_name, KeyStoreEntry::PrivateKeyChain(PrivateKeyChain::new(local_key_id, key, certs)));
    let mut w = ks.writer(password);
    if legacy {
        w = w
            .encryption_algorithm(EncryptionAlgorithm::PbeWithShaAnd3KeyTripleDesCbc)
            .mac_algorithm(MacAlgorithm::HmacSha1)
            .encryption_iterations(2048)
            .mac_iterations(2048);
    }
    w.write().map_err(|e| Error::Pkcs12(e.to_string()))
}
