//! Loading and creating the CA signing keys:
//!
//! - the intermediate: a PEM file in the data directory (optionally passphrase-protected) or a
//!   key on a PKCS#11 token (`[keys.intermediate]`);
//! - the SSH user and host CAs: a PKCS#8 key sealed with `master.key` in the data directory,
//!   or a key on a token (`[keys.ssh_user]`, `[keys.ssh_host]`);
//! - the timestamp authority: the same, as `tsa.key` or `[keys.tsa]`, with its certificate in
//!   `tsa.crt`.

use crate::config::{Config, KeyBackend, KeyConfig};
use crate::crypto::KeyVault;
use crate::paths::{DataDir, write_private};
use anyhow::{Context, Result, bail};
use notario_core::ssh::SshCaKey;
use notario_core::{CaKey, KeyPair, keys};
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

/// The PIN of a token, read once per module and token: the intermediate and both SSH CAs
/// are often on the same token, and the terminal should ask only once.
#[cfg(feature = "pkcs11")]
fn token_pin(k: &KeyConfig, what: &str) -> Result<String> {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    static PINS: OnceLock<Mutex<HashMap<(PathBuf, String), String>>> = OnceLock::new();
    let id = (k.module.clone().unwrap_or_default(), k.token_label.clone().unwrap_or_default());
    let mut pins = PINS.get_or_init(Default::default).lock().unwrap_or_else(|p| p.into_inner());
    if let Some(pin) = pins.get(&id) {
        return Ok(pin.clone());
    }
    let pin = read_secret(
        "NOTARIO_PKCS11_PIN",
        "notario-pkcs11-pin",
        k.pin_file.as_ref(),
        &format!("PKCS#11 user PIN for token '{}': ", id.1),
        &format!("the {what} key is on a PKCS#11 token and needs its PIN"),
    )?;
    pins.insert(id, pin.clone());
    Ok(pin)
}

#[cfg(feature = "pkcs11")]
fn pkcs11_config(k: &KeyConfig, name: &str, what: &str) -> Result<notario_core::pkcs11::Pkcs11Config> {
    k.validate(name)?;
    Ok(notario_core::pkcs11::Pkcs11Config {
        module: k.module.clone().unwrap_or_default(),
        token_label: k.token_label.clone().unwrap_or_default(),
        key_label: k.key_label.clone().unwrap_or_default(),
        pin: token_pin(k, what)?,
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
            let c = pkcs11_config(&cfg.keys.intermediate, "intermediate", "intermediate")?;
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
    let c = pkcs11_config(k, "intermediate", "intermediate")?;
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

/// The two SSH certificate authorities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum SshCaKind {
    User,
    Host,
}

impl SshCaKind {
    pub const ALL: [SshCaKind; 2] = [SshCaKind::User, SshCaKind::Host];

    pub fn as_str(self) -> &'static str {
        match self {
            SshCaKind::User => "user",
            SshCaKind::Host => "host",
        }
    }

    /// The config section name (`[keys.ssh_user]`).
    pub fn config_name(self) -> &'static str {
        match self {
            SshCaKind::User => "ssh_user",
            SshCaKind::Host => "ssh_host",
        }
    }

    pub fn key_config(self, cfg: &Config) -> &KeyConfig {
        match self {
            SshCaKind::User => &cfg.keys.ssh_user,
            SshCaKind::Host => &cfg.keys.ssh_host,
        }
    }

    pub fn key_config_mut(self, cfg: &mut Config) -> &mut KeyConfig {
        match self {
            SshCaKind::User => &mut cfg.keys.ssh_user,
            SshCaKind::Host => &mut cfg.keys.ssh_host,
        }
    }

    pub fn file(self, data: &DataDir) -> PathBuf {
        match self {
            SshCaKind::User => data.ssh_user_ca_key(),
            SshCaKind::Host => data.ssh_host_ca_key(),
        }
    }

    /// Default label of the key pair when it is generated on a token.
    pub fn token_label(self) -> &'static str {
        match self {
            SshCaKind::User => "notario-ssh-user-ca",
            SshCaKind::Host => "notario-ssh-host-ca",
        }
    }

    /// Binds a sealed key file to its role, so the user CA file can't be swapped in for the
    /// host CA (or the other way round).
    fn aad(self) -> &'static [u8] {
        match self {
            SshCaKind::User => b"notario:ssh-user-ca",
            SshCaKind::Host => b"notario:ssh-host-ca",
        }
    }

    fn what(self) -> &'static str {
        match self {
            SshCaKind::User => "SSH user CA",
            SshCaKind::Host => "SSH host CA",
        }
    }

    /// Whether this CA has been set up (its file exists, or it is configured on a token).
    pub fn exists(self, data: &DataDir, cfg: &Config) -> bool {
        match self.key_config(cfg).backend {
            KeyBackend::File => self.file(data).exists(),
            KeyBackend::Pkcs11 => true,
        }
    }
}

/// The SSH CAs the server signs with; `None` until `ssh init` has created them.
#[derive(Default)]
pub struct SshCas {
    pub user: Option<SshCaKey>,
    pub host: Option<SshCaKey>,
}

impl SshCas {
    pub fn get(&self, kind: SshCaKind) -> Option<&SshCaKey> {
        match kind {
            SshCaKind::User => self.user.as_ref(),
            SshCaKind::Host => self.host.as_ref(),
        }
    }
}

const SEALED_TAG: &str = "NOTARIO SEALED KEY";

/// Write a software key sealed with the master key and bound to its role. Refuses to overwrite.
fn write_sealed(path: &std::path::Path, vault: &KeyVault, aad: &[u8], key: &KeyPair) -> Result<()> {
    if path.exists() {
        bail!("{} already exists; refusing to overwrite it", path.display());
    }
    let sealed = vault.seal_aad(&key.serialize_der(), aad)?;
    let pem = pem::encode_config(
        &pem::Pem::new(SEALED_TAG, sealed),
        pem::EncodeConfig::new().set_line_ending(pem::LineEnding::LF),
    );
    write_private(path, pem.as_bytes()).with_context(|| format!("writing {}", path.display()))
}

/// Read a key written by [`write_sealed`].
fn read_sealed(path: &std::path::Path, vault: &KeyVault, aad: &[u8], what: &str) -> Result<KeyPair> {
    let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let p = pem::parse(&text).with_context(|| format!("{} is not a sealed key", path.display()))?;
    if p.tag() != SEALED_TAG {
        bail!("{} is not a sealed key", path.display());
    }
    let der = vault
        .open_aad(p.contents(), aad)
        .with_context(|| format!("unsealing {} (wrong master.key, or not the {what} file?)", path.display()))?;
    Ok(keys::load_pkcs8_der(&der)?)
}

/// Write a software SSH CA key sealed with the master key. Refuses to overwrite.
pub fn write_sealed_ssh_key(data: &DataDir, vault: &KeyVault, kind: SshCaKind, key: &KeyPair) -> Result<()> {
    write_sealed(&kind.file(data), vault, kind.aad(), key)
}

/// Load one SSH CA. `Ok(None)` when it has not been set up (an install from before 0.5 that
/// hasn't run `notario-server ssh init`).
pub fn load_ssh(data: &DataDir, cfg: &Config, vault: &KeyVault, kind: SshCaKind) -> Result<Option<SshCaKey>> {
    let k = kind.key_config(cfg);
    let key: CaKey = match k.backend {
        KeyBackend::File => {
            let path = kind.file(data);
            if !path.exists() {
                return Ok(None);
            }
            read_sealed(&path, vault, kind.aad(), kind.what())?.into()
        }
        #[cfg(feature = "pkcs11")]
        KeyBackend::Pkcs11 => {
            let c = pkcs11_config(k, &format!("keys.{}", kind.config_name()), kind.what())?;
            let key = notario_core::pkcs11::Pkcs11Key::open(&c)
                .with_context(|| format!("opening the {} key on the token", kind.what()))?;
            CaKey::Pkcs11(key)
        }
        #[cfg(not(feature = "pkcs11"))]
        KeyBackend::Pkcs11 => bail!("this build has no PKCS#11 support (rebuild with the `pkcs11` feature)"),
    };
    Ok(Some(SshCaKey::new(key).with_context(|| format!("the {} key", kind.what()))?))
}

pub fn load_ssh_cas(data: &DataDir, cfg: &Config, vault: &KeyVault) -> Result<SshCas> {
    Ok(SshCas {
        user: load_ssh(data, cfg, vault, SshCaKind::User)?,
        host: load_ssh(data, cfg, vault, SshCaKind::Host)?,
    })
}

/// Generate an SSH CA key on the token described by `k` (its `key_label` names the key).
#[cfg(feature = "pkcs11")]
pub fn generate_ssh_on_token(k: &KeyConfig, kind: SshCaKind, alg: notario_core::KeyAlgorithm) -> Result<SshCaKey> {
    let c = pkcs11_config(k, &format!("keys.{}", kind.config_name()), kind.what())?;
    let key = notario_core::pkcs11::Pkcs11Key::generate(&c, alg)
        .with_context(|| format!("generating the {} key on the token", kind.what()))?;
    Ok(SshCaKey::new(CaKey::Pkcs11(key))?)
}

#[cfg(not(feature = "pkcs11"))]
pub fn generate_ssh_on_token(_: &KeyConfig, _: SshCaKind, _: notario_core::KeyAlgorithm) -> Result<SshCaKey> {
    bail!("this build has no PKCS#11 support (rebuild with the `pkcs11` feature)")
}

/// One line for `status`: type, fingerprint and where the key lives.
pub fn describe_ssh(kind: SshCaKind, ca: Option<&SshCaKey>) -> String {
    let Some(ca) = ca else {
        return "not set up (run `notario-server ssh init`)".into();
    };
    let place = match ca.key() {
        CaKey::Software(_) => {
            let file = kind.file(&DataDir(PathBuf::new()));
            format!("file {}, sealed", file.display())
        }
        #[cfg(feature = "pkcs11")]
        key => describe(key),
    };
    format!("{} {} ({place})", ca.type_name(), ca.fingerprint())
}

/// Binds `tsa.key` to its role, like the SSH CA files.
const TSA_AAD: &[u8] = b"notario:tsa";

/// Write the timestamp authority's software key, sealed with the master key.
pub fn write_sealed_tsa_key(data: &DataDir, vault: &KeyVault, key: &KeyPair) -> Result<()> {
    write_sealed(&data.tsa_key(), vault, TSA_AAD, key)
}

/// Load the timestamp authority's key. Called only when `tsa.crt` exists.
pub fn load_tsa_key(data: &DataDir, cfg: &Config, vault: &KeyVault) -> Result<CaKey> {
    let k = &cfg.keys.tsa;
    match k.backend {
        KeyBackend::File => Ok(read_sealed(&data.tsa_key(), vault, TSA_AAD, "timestamp authority")?.into()),
        #[cfg(feature = "pkcs11")]
        KeyBackend::Pkcs11 => {
            let c = pkcs11_config(k, "keys.tsa", "timestamp authority")?;
            let key = notario_core::pkcs11::Pkcs11Key::open(&c)
                .context("opening the timestamp authority key on the token")?;
            Ok(CaKey::Pkcs11(key))
        }
        #[cfg(not(feature = "pkcs11"))]
        KeyBackend::Pkcs11 => bail!("this build has no PKCS#11 support (rebuild with the `pkcs11` feature)"),
    }
}

/// Load the timestamp authority: `Ok(None)` until `notario-server tsa init` has run.
/// `intermediate_der` is sent with tokens when clients ask for certificates, and must have
/// issued `tsa.crt`.
pub fn load_tsa(
    data: &DataDir,
    cfg: &Config,
    vault: &KeyVault,
    intermediate_der: &[u8],
) -> Result<Option<notario_core::tsa::Tsa>> {
    let path = data.tsa_cert();
    if !path.exists() {
        return Ok(None);
    }
    let pem = std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    let der = notario_core::inspect::pem_bundle_to_ders(&pem)?
        .into_iter()
        .next()
        .with_context(|| format!("{} holds no certificate", path.display()))?;
    notario_core::inspect::verify_signed_by(&der, intermediate_der).with_context(|| {
        format!("{} was not issued by this intermediate; run `notario-server tsa init --replace`", path.display())
    })?;
    let key = load_tsa_key(data, cfg, vault)?;
    let tsa = notario_core::tsa::Tsa::new(key, &der, &[intermediate_der.to_vec()], &cfg.tsa.policy_oid)
        .with_context(|| format!("the timestamp authority in {}", path.display()))?;
    Ok(Some(tsa))
}

/// Generate the timestamp authority's key on the token described by `k`.
#[cfg(feature = "pkcs11")]
pub fn generate_tsa_on_token(k: &KeyConfig, alg: notario_core::KeyAlgorithm) -> Result<CaKey> {
    let c = pkcs11_config(k, "keys.tsa", "timestamp authority")?;
    let key = notario_core::pkcs11::Pkcs11Key::generate(&c, alg)
        .context("generating the timestamp authority key on the token")?;
    Ok(CaKey::Pkcs11(key))
}

#[cfg(not(feature = "pkcs11"))]
pub fn generate_tsa_on_token(_: &KeyConfig, _: notario_core::KeyAlgorithm) -> Result<CaKey> {
    bail!("this build has no PKCS#11 support (rebuild with the `pkcs11` feature)")
}

/// One line for `status`.
pub fn describe_tsa(data: &DataDir, tsa: Option<&notario_core::tsa::Tsa>) -> String {
    let Some(tsa) = tsa else {
        return "not set up (run `notario-server tsa init`)".into();
    };
    let place = match tsa.key() {
        CaKey::Software(_) => {
            format!("file {}, sealed", data.tsa_key().file_name().unwrap_or_default().to_string_lossy())
        }
        #[cfg(feature = "pkcs11")]
        key => describe(key),
    };
    match notario_core::inspect::parse_der(tsa.cert_der()) {
        Ok(info) => format!(
            "{} (serial {}, expires {}, policy {}, key {place})",
            info.subject,
            info.serial,
            crate::db::fmt_date(info.not_after.unix_timestamp()),
            tsa.policy()
        ),
        Err(_) => format!("policy {}, key {place}", tsa.policy()),
    }
}

/// Open a key pair on the token described by `k` (its `key_label` names it). `name` is the
/// setting's name for errors, `what` the key's role for the PIN prompt.
#[cfg(feature = "pkcs11")]
pub fn open_token_key(k: &KeyConfig, name: &str, what: &str) -> Result<CaKey> {
    let c = pkcs11_config(k, name, what)?;
    let key = notario_core::pkcs11::Pkcs11Key::open(&c).with_context(|| format!("opening the {what} on the token"))?;
    Ok(CaKey::Pkcs11(key))
}

#[cfg(not(feature = "pkcs11"))]
pub fn open_token_key(_: &KeyConfig, _: &str, _: &str) -> Result<CaKey> {
    bail!("this build has no PKCS#11 support (rebuild with the `pkcs11` feature)")
}

/// Generate a key pair on the token described by `k`, labelled with its `key_label`.
#[cfg(feature = "pkcs11")]
pub fn generate_token_key(k: &KeyConfig, name: &str, what: &str, alg: notario_core::KeyAlgorithm) -> Result<CaKey> {
    let c = pkcs11_config(k, name, what)?;
    let key = notario_core::pkcs11::Pkcs11Key::generate(&c, alg)
        .with_context(|| format!("generating the {what} on the token"))?;
    Ok(CaKey::Pkcs11(key))
}

#[cfg(not(feature = "pkcs11"))]
pub fn generate_token_key(_: &KeyConfig, _: &str, _: &str, _: notario_core::KeyAlgorithm) -> Result<CaKey> {
    bail!("this build has no PKCS#11 support (rebuild with the `pkcs11` feature)")
}
