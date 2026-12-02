//! Loading and creating the CA signing keys: a PEM file in the data directory (optionally
//! passphrase-protected) or a key on a PKCS#11 token (`[keys.intermediate]`).

use crate::config::{Config, KeyBackend, KeyConfig};
use crate::paths::DataDir;
use anyhow::{Context, Result, bail};
use notario_core::{CaKey, keys};
use std::path::PathBuf;

/// Read a secret from, in order: an environment variable, a file named by `<VAR>_FILE`,
/// a systemd credential, a configured file, or the terminal.
fn read_secret(var: &str, credential: &str, cfg_file: Option<&PathBuf>, prompt: &str, what: &str) -> Result<String> {
    if let Ok(p) = std::env::var(var) {
        return Ok(p);
    }
    let file = std::env::var(format!("{var}_FILE"))
        .map(PathBuf::from)
        .ok()
        .or_else(|| std::env::var("CREDENTIALS_DIRECTORY").ok().map(|d| PathBuf::from(d).join(credential)))
        .filter(|f| f.exists())
        .or_else(|| cfg_file.cloned());
    if let Some(f) = file {
        return Ok(std::fs::read_to_string(&f)
            .with_context(|| format!("reading {}", f.display()))?
            .trim_end_matches(['\r', '\n'])
            .to_string());
    }
    if stdin_is_terminal() {
        return Ok(rpassword::prompt_password(prompt)?);
    }
    bail!("{what}: set {var}, {var}_FILE or the systemd credential {credential}")
}

fn stdin_is_terminal() -> bool {
    use std::io::IsTerminal;
    std::io::stdin().is_terminal()
}

pub fn read_passphrase() -> Result<String> {
    read_secret(
        "NOTARIO_KEY_PASSPHRASE",
        "notario-key-passphrase",
        None,
        "Intermediate key passphrase: ",
        "the intermediate key is encrypted",
    )
}

#[cfg(feature = "pkcs11")]
fn pkcs11_config(k: &KeyConfig) -> Result<notario_core::pkcs11::Pkcs11Config> {
    k.validate("intermediate")?;
    Ok(notario_core::pkcs11::Pkcs11Config {
        module: k.module.clone().unwrap_or_default(),
        token_label: k.token_label.clone().unwrap_or_default(),
        key_label: k.key_label.clone().unwrap_or_default(),
        pin: read_secret(
            "NOTARIO_PKCS11_PIN",
            "notario-pkcs11-pin",
            k.pin_file.as_ref(),
            "PKCS#11 user PIN: ",
            "the intermediate key is on a PKCS#11 token and needs its PIN",
        )?,
    })
}

/// Load the intermediate signing key the configuration points at.
pub fn load_intermediate(data: &DataDir, cfg: &Config) -> Result<CaKey> {
    match cfg.keys.intermediate.backend {
        KeyBackend::File => {
            let pem = std::fs::read_to_string(data.intermediate_key())
                .with_context(|| format!("reading {} (did you run `init`?)", data.intermediate_key().display()))?;
            let key = if keys::is_encrypted_pem(&pem) {
                keys::decrypt_pem(&pem, &read_passphrase()?)?
            } else {
                keys::load_pem(&pem)?
            };
            Ok(key.into())
        }
        #[cfg(feature = "pkcs11")]
        KeyBackend::Pkcs11 => {
            let c = pkcs11_config(&cfg.keys.intermediate)?;
            let key = notario_core::pkcs11::Pkcs11Key::open(&c).context("opening the intermediate key on the token")?;
            Ok(CaKey::Pkcs11(key))
        }
        #[cfg(not(feature = "pkcs11"))]
        KeyBackend::Pkcs11 => bail!("this build has no PKCS#11 support (rebuild with the `pkcs11` feature)"),
    }
}

/// Generate a new intermediate key on the token described by `k`.
#[cfg(feature = "pkcs11")]
pub fn generate_on_token(k: &KeyConfig, alg: notario_core::KeyAlgorithm) -> Result<CaKey> {
    let c = pkcs11_config(k)?;
    let key =
        notario_core::pkcs11::Pkcs11Key::generate(&c, alg).context("generating the intermediate key on the token")?;
    Ok(CaKey::Pkcs11(key))
}

/// One line for `status`.
pub fn describe(key: &CaKey) -> String {
    match key {
        CaKey::Software(_) => "file (intermediate.key)".into(),
        #[cfg(feature = "pkcs11")]
        CaKey::Pkcs11(k) => format!("PKCS#11, {}", k.describe()),
    }
}
