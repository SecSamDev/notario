//! `notario ssh`: SSH certificates for the logged-in user (`notario login --web`).

use crate::client::{self, Api, CLI_TOKEN_PREFIX};
use anyhow::{Context, Result, bail};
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

#[cfg(test)]
mod tests {
    use super::*;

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
