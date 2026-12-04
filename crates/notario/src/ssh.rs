//! `notario ssh`: SSH certificates for the logged-in user (`notario login --web`), and host
//! certificates for this machine's sshd (`host-cert`).

use crate::client::{self, Api, CLI_TOKEN_PREFIX};
use anyhow::{Context, Result, bail};
use notario_core::ssh::{CertKind, ParsedCert, SshPublicKey, cert};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Largest public key file read (an RSA-16384 line is well below this).
const MAX_PUBKEY: u64 = 16 * 1024;

/// What the saved credential is.
#[derive(Debug, PartialEq, Eq)]
pub enum Session {
    /// A command-line session that has not expired.
    Valid,
    /// No token, or a command-line session that has expired.
    Needed,
    /// An API token: SSH user certificates need a person.
    ApiToken,
}

pub fn session_state(token: Option<&str>, expires_at: Option<i64>, now: i64) -> Session {
    match token {
        None => Session::Needed,
        Some(t) if !t.starts_with(CLI_TOKEN_PREFIX) => Session::ApiToken,
        Some(_) if expires_at.is_some_and(|e| e <= now) => Session::Needed,
        Some(_) => Session::Valid,
    }
}

/// `~/.ssh/notario_ed25519`.
pub fn default_key() -> Result<PathBuf> {
    Ok(client::home_dir()
        .context("no home directory (HOME / USERPROFILE): pass --key")?
        .join(".ssh")
        .join("notario_ed25519"))
}

/// `key.pub`, accepting a key given as its `.pub` file too: `(private, public)`.
pub fn key_paths(key: &Path) -> (PathBuf, PathBuf) {
    let s = key.to_string_lossy();
    match s.strip_suffix(".pub") {
        Some(base) => (PathBuf::from(base), key.to_path_buf()),
        None => (key.to_path_buf(), PathBuf::from(format!("{s}.pub"))),
    }
}

/// Where OpenSSH looks for the certificate of `key`: `<key>-cert.pub`.
pub fn cert_path(key: &Path) -> PathBuf {
    PathBuf::from(format!("{}-cert.pub", key.to_string_lossy()))
}

fn ensure_session() -> Result<()> {
    let c = client::load_config();
    match session_state(c.token.as_deref(), c.token_expires_at, client::now()) {
        Session::Valid => Ok(()),
        Session::ApiToken => bail!(
            "SSH user certificates need a personal session, not an API token: run `notario login --web` \
             (this replaces the saved API token)"
        ),
        Session::Needed => {
            eprintln!("No valid command-line session: logging in through the browser first.");
            client::login_web(None, None, None)
        }
    }
}

fn ssh_keygen_new(key: &Path) -> Result<()> {
    if let Some(dir) = key.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if dir.file_name().is_some_and(|n| n == ".ssh") {
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
            }
        }
    }
    let comment = format!("notario@{}", client::hostname());
    let status = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", &comment, "-f"])
        .arg(key)
        .status()
        .context("running ssh-keygen (install the OpenSSH client, or pass --key with an existing key)")?;
    if !status.success() {
        bail!("ssh-keygen failed to create {}", key.display());
    }
    eprintln!("Created a new key: {}", key.display());
    Ok(())
}

pub struct LoginArgs {
    pub key: Option<PathBuf>,
    pub principals: Vec<String>,
    pub hours: Option<u32>,
    pub agent: bool,
}

/// Get a user certificate for this machine's key and write it next to the key.
pub fn login(a: LoginArgs) -> Result<()> {
    ensure_session()?;
    let api = Api::from_config()?;
    let (key, pub_path) = key_paths(&match a.key {
        Some(k) => k,
        None => default_key()?,
    });
    if !pub_path.exists() {
        if key.exists() {
            bail!(
                "{} has no public key file: run `ssh-keygen -y -f {} > {}`",
                key.display(),
                key.display(),
                pub_path.display()
            );
        }
        ssh_keygen_new(&key)?;
    }
    if std::fs::metadata(&pub_path)?.len() > MAX_PUBKEY {
        bail!("{} is too large to be a public key", pub_path.display());
    }
    let public_key = std::fs::read_to_string(&pub_path).with_context(|| format!("reading {}", pub_path.display()))?;
    let principals = (!a.principals.is_empty()).then_some(a.principals);
    let v: Value = api
        .post("/ssh/user", &json!({ "public_key": public_key.trim(), "principals": principals, "hours": a.hours }))?
        .json()?;
    let cert = v["certificate"].as_str().context("server sent no certificate")?;
    let cert_file = cert_path(&key);
    std::fs::write(&cert_file, format!("{cert}\n")).with_context(|| format!("writing {}", cert_file.display()))?;
    let names: Vec<&str> =
        v["principals"].as_array().map(|a| a.iter().filter_map(|p| p.as_str()).collect()).unwrap_or_default();
    let until = v["valid_before"].as_str().unwrap_or("?");
    println!("SSH certificate {} written to {}", v["serial"].as_str().unwrap_or("?"), cert_file.display());
    println!("  log in as: {}", names.join(", "));
    println!("  valid until: {until}");
    if a.agent {
        add_to_agent(&key, until)?;
    } else {
        let first = names.iter().find(|n| **n != names[0]).or(names.first()).copied().unwrap_or("user");
        println!("  use it:    ssh -i {} {first}@host", key.display());
        println!("  (ssh picks up {} next to the key; or --agent to load both into ssh-agent)", cert_file.display());
    }
    Ok(())
}

/// `ssh-add -t <seconds left> key`: loads the key and its certificate until it expires.
fn add_to_agent(key: &Path, valid_before: &str) -> Result<()> {
    if std::env::var_os("SSH_AUTH_SOCK").is_none() && !cfg!(windows) {
        eprintln!("warning: no ssh-agent (SSH_AUTH_SOCK is not set); the certificate is on disk only");
        return Ok(());
    }
    let left = time::OffsetDateTime::parse(valid_before, &time::format_description::well_known::Rfc3339)
        .map(|t| t.unix_timestamp() - client::now())
        .unwrap_or(3600)
        .max(60);
    let status =
        Command::new("ssh-add").arg("-t").arg(left.to_string()).arg(key).status().context("running ssh-add")?;
    if !status.success() {
        bail!("ssh-add failed");
    }
    println!("  loaded into ssh-agent for {} minutes", left / 60);
    Ok(())
}

pub fn list(kind: Option<String>, all: bool, json_out: bool) -> Result<()> {
    let api = Api::from_config()?;
    let mut q: Vec<(&str, String)> = vec![("limit", "1000".into())];
    if let Some(k) = kind {
        q.push(("kind", k));
    }
    if !all && client::load_config().token.as_deref().is_some_and(|t| t.starts_with(CLI_TOKEN_PREFIX)) {
        q.push(("mine", "true".into()));
    }
    let v: Vec<Value> = api.get_query("/ssh/certs", &q)?.json()?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&v)?);
        return Ok(());
    }
    if v.is_empty() {
        println!("(no SSH certificates)");
        return Ok(());
    }
    println!("{:<20} {:<5} {:<8} {:<21} PRINCIPALS", "SERIAL", "KIND", "STATUS", "VALID UNTIL");
    for c in &v {
        let names: Vec<&str> =
            c["principals"].as_array().map(|a| a.iter().filter_map(|p| p.as_str()).collect()).unwrap_or_default();
        println!(
            "{:<20} {:<5} {:<8} {:<21} {}",
            c["serial"].as_str().unwrap_or(""),
            c["kind"].as_str().unwrap_or(""),
            c["status"].as_str().unwrap_or(""),
            c["valid_before"].as_str().unwrap_or(""),
            names.join(",")
        );
    }
    Ok(())
}

pub fn revoke(serial: &str) -> Result<()> {
    let api = Api::from_config()?;
    let v: Value = api.post(&format!("/ssh/certs/{}/revoke", serial.trim()), &json!({}))?.json()?;
    println!("Revoked SSH certificate {} ({})", serial.trim(), v["certificate"]["key_id"].as_str().unwrap_or(""));
    Ok(())
}

/// The host keys `host-cert` certifies when no `--key` is given (those that exist).
pub const HOST_KEYS: [&str; 3] =
    ["/etc/ssh/ssh_host_ed25519_key.pub", "/etc/ssh/ssh_host_ecdsa_key.pub", "/etc/ssh/ssh_host_rsa_key.pub"];

/// Whether a host certificate on disk must be replaced.
#[derive(Debug, PartialEq, Eq)]
pub enum Renewal {
    Keep,
    Renew(&'static str),
}

/// Renew when the certificate is missing, is for another key or other names, or has less than
/// a third of its lifetime left. Names compare without case (DNS names).
pub fn needs_renewal(existing: Option<&ParsedCert>, names: &[String], key_blob: &[u8], now: u64) -> Renewal {
    let Some(c) = existing else { return Renewal::Renew("no certificate yet") };
    if c.kind != CertKind::Host {
        return Renewal::Renew("it is not a host certificate");
    }
    if c.key.blob() != key_blob {
        return Renewal::Renew("it certifies another key");
    }
    let norm = |v: &[String]| {
        let mut v: Vec<String> = v.iter().map(|n| n.to_ascii_lowercase()).collect();
        v.sort();
        v.dedup();
        v
    };
    if norm(&c.principals) != norm(names) {
        return Renewal::Renew("the names changed");
    }
    if now >= c.valid_before {
        return Renewal::Renew("it has expired");
    }
    let lifetime = c.valid_before.saturating_sub(c.valid_after);
    if (c.valid_before - now).saturating_mul(3) < lifetime {
        return Renewal::Renew("less than a third of its lifetime is left");
    }
    Renewal::Keep
}

pub struct HostCertArgs {
    pub keys: Vec<PathBuf>,
    pub names: Vec<String>,
    pub days: Option<u32>,
    pub renew: bool,
    pub token_file: Option<PathBuf>,
}

fn read_bounded(path: &Path, max: u64, what: &str) -> Result<String> {
    let len = std::fs::metadata(path).with_context(|| format!("reading {}", path.display()))?.len();
    if len > max {
        bail!("{} is too large to be {what}", path.display());
    }
    std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))
}

/// Write `content` to `path` through a temporary file in the same directory, so sshd never
/// reads half a certificate.
fn write_atomic(path: &Path, content: &str) -> Result<()> {
    let tmp = PathBuf::from(format!("{}.notario-tmp", path.to_string_lossy()));
    std::fs::write(&tmp, content).with_context(|| format!("writing {}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))?;
    }
    std::fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))?;
    Ok(())
}

/// Get (or with `--renew`, renew when needed) host certificates for this machine's host keys.
pub fn host_cert(a: HostCertArgs) -> Result<()> {
    let keys: Vec<PathBuf> = if a.keys.is_empty() {
        let found: Vec<PathBuf> = HOST_KEYS.iter().map(PathBuf::from).filter(|p| p.exists()).collect();
        if found.is_empty() {
            bail!("no host keys found in /etc/ssh: pass --key /path/to/ssh_host_…_key.pub");
        }
        found
    } else {
        a.keys
    };
    let mut api: Option<Api> = None;
    let mut written = 0;
    let now = client::now().max(0) as u64;
    for k in keys {
        let (private, pub_path) = key_paths(&k);
        let key = SshPublicKey::parse_line(&read_bounded(&pub_path, MAX_PUBKEY, "a public key")?)
            .with_context(|| format!("reading {}", pub_path.display()))?;
        let cert_file = cert_path(&private);
        let existing = if cert_file.exists() {
            match read_bounded(&cert_file, cert::MAX_CERT_LEN as u64, "a certificate").map(|s| cert::parse_line(&s)) {
                Ok(Ok(c)) => Some(c),
                _ => None,
            }
        } else {
            None
        };
        let names = match (&a.names[..], &existing) {
            ([], Some(c)) if a.renew => c.principals.clone(),
            ([], _) => bail!("pass --name for the names clients use to reach this host (repeat for several)"),
            (n, _) => n.to_vec(),
        };
        if a.renew {
            match needs_renewal(existing.as_ref(), &names, key.blob(), now) {
                Renewal::Keep => {
                    let until = existing.as_ref().map_or(0, |c| c.valid_before.min(i64::MAX as u64) as i64);
                    println!("{}: still valid until {}", cert_file.display(), client::fmt_time(until));
                    continue;
                }
                Renewal::Renew(why) => println!("{}: renewing ({why})", cert_file.display()),
            }
        }
        if api.is_none() {
            api = Some(match &a.token_file {
                Some(f) => {
                    let server = client::load_config()
                        .server
                        .context("no server configured: set NOTARIO_URL or run `notario login --server …`")?;
                    Api::new(&server, &client::read_token_file(f)?)?
                }
                None => Api::from_config()?,
            });
        }
        let v: Value = api
            .as_ref()
            .expect("set above")
            .post("/ssh/host", &json!({ "public_key": key.to_line(), "names": names, "days": a.days }))?
            .json()?;
        let line = v["certificate"].as_str().context("server sent no certificate")?;
        write_atomic(&cert_file, &format!("{line}\n"))?;
        written += 1;
        println!(
            "{}: issued serial {} for {} until {}",
            cert_file.display(),
            v["serial"].as_str().unwrap_or("?"),
            names.join(", "),
            v["valid_before"].as_str().unwrap_or("?")
        );
    }
    // Only for people at a terminal: the installer and the renewal job reload sshd themselves.
    if written > 0 && std::io::IsTerminal::is_terminal(&std::io::stdout()) {
        eprintln!(
            "Point sshd at the certificate (HostCertificate <file> in sshd_config) and reload it \
             (systemctl reload ssh) so it serves the new certificate."
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(kind: CertKind, names: &[&str], after: u64, before: u64) -> ParsedCert {
        ParsedCert {
            key: SshPublicKey::parse_line(KEY).unwrap(),
            serial: 9,
            kind,
            key_id: "h".into(),
            principals: names.iter().map(|s| s.to_string()).collect(),
            valid_after: after,
            valid_before: before,
            ca_key: vec![1],
        }
    }

    const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIL59ILn27m056bpaaU7q8nAoGpW0EI4KBn+RNTfY8qQf";
    const OTHER: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPsdx2NHQB2EEOYw0wXLmBQBhN2O1xxmNnF8fP1ABr4a";

    #[test]
    fn renewal() {
        let key = SshPublicKey::parse_line(KEY).unwrap();
        let names = vec!["web1.lan".to_string(), "10.0.0.5".to_string()];
        let c = parsed(CertKind::Host, &["10.0.0.5", "WEB1.lan"], 1000, 4000);
        // Fresh, names in another order and case: keep.
        assert_eq!(needs_renewal(Some(&c), &names, key.blob(), 1500), Renewal::Keep);
        assert_eq!(needs_renewal(Some(&c), &names, key.blob(), 2999), Renewal::Keep);
        assert!(matches!(needs_renewal(Some(&c), &names, key.blob(), 3001), Renewal::Renew(_)));
        assert!(matches!(needs_renewal(Some(&c), &names, key.blob(), 4000), Renewal::Renew(_)));
        assert!(matches!(needs_renewal(None, &names, key.blob(), 1500), Renewal::Renew(_)));
        let other = SshPublicKey::parse_line(OTHER).unwrap();
        assert!(matches!(needs_renewal(Some(&c), &names, other.blob(), 1500), Renewal::Renew(_)));
        assert!(matches!(needs_renewal(Some(&c), &names[..1], key.blob(), 1500), Renewal::Renew(_)));
        let user = parsed(CertKind::User, &["10.0.0.5", "web1.lan"], 1000, 4000);
        assert!(matches!(needs_renewal(Some(&user), &names, key.blob(), 1500), Renewal::Renew(_)));
    }

    #[test]
    fn sessions() {
        assert_eq!(session_state(None, None, 100), Session::Needed);
        assert_eq!(session_state(Some("notario_abc"), None, 100), Session::ApiToken);
        assert_eq!(session_state(Some("notario_cli_abc"), Some(200), 100), Session::Valid);
        assert_eq!(session_state(Some("notario_cli_abc"), Some(100), 100), Session::Needed);
        // A session token from NOTARIO_TOKEN has no saved expiry: the server decides.
        assert_eq!(session_state(Some("notario_cli_abc"), None, 100), Session::Valid);
    }

    #[test]
    fn paths() {
        let (k, p) = key_paths(Path::new("/h/.ssh/id_ed25519"));
        assert_eq!((k.to_str().unwrap(), p.to_str().unwrap()), ("/h/.ssh/id_ed25519", "/h/.ssh/id_ed25519.pub"));
        let (k, p) = key_paths(Path::new("/h/.ssh/id_ed25519.pub"));
        assert_eq!((k.to_str().unwrap(), p.to_str().unwrap()), ("/h/.ssh/id_ed25519", "/h/.ssh/id_ed25519.pub"));
        assert_eq!(
            cert_path(Path::new("/h/.ssh/notario_ed25519")).to_str().unwrap(),
            "/h/.ssh/notario_ed25519-cert.pub"
        );
    }
}
