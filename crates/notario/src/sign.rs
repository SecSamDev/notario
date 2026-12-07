//! `notario sign`: sign files with a managed code-signing key that never leaves the server.
//!
//! signtool splits Authenticode signing in two: `signtool sign /dg DIR` writes `<file>.dig`, the
//! base64 SHA-256 (or SHA-384) of the signed attributes it is about to sign, and
//! `signtool sign /di DIR` embeds the signature it finds in `<file>.dig.signed`. In between,
//! Notario signs the digest (`POST /api/v1/sign`). `notario sign digest` does the middle step
//! for `.dig` files made elsewhere; `notario sign file` runs the whole sequence, then
//! timestamps with Notario's TSA.

use crate::client::Api;
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

/// A `.dig` file is 44 (SHA-256) or 64 (SHA-384) base64 characters.
const MAX_DIG: u64 = 1024;
/// How often a request waiting for approval is polled.
const POLL: Duration = Duration::from_secs(3);

pub struct Common {
    pub key: String,
    /// sha256 or sha384; `None` picks the key's own (from `GET /sign/keys`).
    pub alg: Option<String>,
    pub reason: String,
    /// Give up waiting for approval after this many seconds.
    pub wait: u64,
    pub token_file: Option<PathBuf>,
}

fn is_base64(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
}

/// The digest algorithm: the one asked for, or the key's first (ECDSA P-384 keys only sign
/// SHA-384).
fn digest_alg(api: &Api, c: &Common) -> Result<String> {
    if let Some(a) = &c.alg {
        return Ok(a.to_ascii_lowercase());
    }
    let keys: Vec<Value> = api.get("/sign/keys")?.json()?;
    let key = keys
        .iter()
        .find(|k| k["name"] == c.key.as_str())
        .with_context(|| format!("no signing key '{}' that you may sign with (see `GET /api/v1/sign/keys`)", c.key))?;
    Ok(key["digest_algs"][0].as_str().unwrap_or("sha256").to_string())
}

/// Read a `.dig` file: one line of base64.
fn read_dig(path: &Path) -> Result<String> {
    let meta = std::fs::metadata(path).with_context(|| format!("reading {}", path.display()))?;
    if meta.len() > MAX_DIG {
        bail!("{} is too large to be a signtool digest file", path.display());
    }
    let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let d = text.trim();
    if !is_base64(d) {
        bail!("{} does not hold a base64 digest", path.display());
    }
    Ok(d.to_string())
}

/// Sign one digest; waits for approval when the key needs it. Returns the base64 signature.
fn sign_one(api: &Api, c: &Common, alg: &str, digest: &str, file_name: &str) -> Result<String> {
    let resp = api.post(
        "/sign",
        &json!({ "key": c.key, "digest_alg": alg, "digest": digest, "file_name": file_name, "reason": c.reason }),
    )?;
    let pending = resp.status() == reqwest::StatusCode::ACCEPTED;
    let body: Value = resp.json().context("reading the signing response")?;
    if !pending {
        return signature(&body);
    }
    let id = body["request_id"].as_str().context("server sent no request id")?.to_string();
    eprintln!(
        "{file_name}: waiting for approval (request {id}). An admin of the key's team approves it at {}/signing/{}",
        api.server(),
        c.key
    );
    let deadline = Instant::now() + Duration::from_secs(c.wait);
    loop {
        if Instant::now() > deadline {
            bail!("{file_name}: no decision within {} seconds (request {id} stays open until it expires)", c.wait);
        }
        std::thread::sleep(POLL);
        let r: Value = api.get(&format!("/sign/{id}"))?.json()?;
        match r["status"].as_str() {
            Some("pending") | Some("signing") => {}
            Some("signed") => {
                eprintln!("{file_name}: approved by {}", r["decided_by"].as_str().unwrap_or("?"));
                return signature(&r);
            }
            Some("denied") => bail!(
                "{file_name}: denied by {}{}",
                r["decided_by"].as_str().unwrap_or("?"),
                r["note"].as_str().map(|n| format!(": {n}")).unwrap_or_default()
            ),
            Some(other) => bail!("{file_name}: request {id} is {other}"),
            None => bail!("{file_name}: unexpected answer for request {id}"),
        }
    }
}

fn signature(body: &Value) -> Result<String> {
    let s = body["signature"].as_str().context("server sent no signature")?;
    if !is_base64(s) || s.len() > 4096 {
        bail!("server sent a malformed signature");
    }
    Ok(s.to_string())
}

/// The name the audit log and the approver see: the file name without `.dig`.
fn signed_name(dig: &Path) -> String {
    let name = dig.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    name.strip_suffix(".dig").unwrap_or(&name).to_string()
}

/// `notario sign digest`: sign `.dig` files, writing `<file>.dig.signed` next to each.
pub fn digest(c: Common, digs: Vec<PathBuf>, file_name: Option<String>) -> Result<()> {
    if digs.is_empty() {
        bail!("name at least one .dig file");
    }
    if file_name.is_some() && digs.len() > 1 {
        bail!("--file-name only works with a single .dig file");
    }
    let api = Api::with_token_file(c.token_file.as_deref())?;
    let alg = digest_alg(&api, &c)?;
    for dig in &digs {
        let d = read_dig(dig)?;
        let name = file_name.clone().unwrap_or_else(|| signed_name(dig));
        let sig = sign_one(&api, &c, &alg, &d, &name)?;
        let out = PathBuf::from(format!("{}.signed", dig.display()));
        std::fs::write(&out, sig.as_bytes()).with_context(|| format!("writing {}", out.display()))?;
        println!("{}", out.display());
    }
    Ok(())
}

pub struct FileArgs {
    pub common: Common,
    pub files: Vec<PathBuf>,
    pub signtool: Option<PathBuf>,
    /// RFC 3161 URL; `None` asks the server for its TSA (`urls.tsa` in `GET /api/v1/ca`).
    pub tsa: Option<String>,
    pub no_timestamp: bool,
}

fn run(tool: &Path, args: &[&std::ffi::OsStr], what: &str) -> Result<()> {
    let out = Command::new(tool).args(args).output().with_context(|| format!("running {}", tool.display()))?;
    if !out.status.success() {
        bail!(
            "signtool {what} failed ({}):\n{}{}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(())
}

/// A fresh private directory for the digests.
fn work_dir() -> Result<PathBuf> {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("notario-sign-{}-{nanos}", std::process::id()));
    std::fs::create_dir(&dir).with_context(|| format!("creating {}", dir.display()))?;
    Ok(dir)
}

/// The `.dig` signtool wrote for `file` in `dir`: `<name>.dig`.
fn dig_for(dir: &Path, file: &Path) -> Result<PathBuf> {
    let name = file.file_name().context("not a file")?.to_string_lossy().into_owned();
    let p = dir.join(format!("{name}.dig"));
    if p.exists() {
        return Ok(p);
    }
    bail!("signtool wrote no digest for {} (expected {})", file.display(), p.display())
}

/// `notario sign file`: signtool `/dg`, Notario signs, signtool `/di`, then a timestamp.
pub fn file(a: FileArgs) -> Result<()> {
    if a.files.is_empty() {
        bail!("name at least one file to sign");
    }
    let mut seen = std::collections::HashSet::new();
    for f in &a.files {
        if !f.is_file() {
            bail!("{} is not a file", f.display());
        }
        let name = f.file_name().map(|n| n.to_ascii_lowercase()).context("not a file")?;
        if !seen.insert(name) {
            bail!("two files are named {}: sign them in separate runs", f.display());
        }
    }
    let tool = a
        .signtool
        .clone()
        .or_else(|| std::env::var_os("NOTARIO_SIGNTOOL").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("signtool"));
    let c = &a.common;
    let api = Api::with_token_file(c.token_file.as_deref())?;
    let alg = digest_alg(&api, c)?;
    if alg != "sha256" && alg != "sha384" {
        bail!("unsupported digest algorithm '{alg}' (sha256, sha384)");
    }
    let tsa = match (&a.tsa, a.no_timestamp) {
        (_, true) => None,
        (Some(u), false) => Some(u.clone()),
        (None, false) => {
            let ca: Value = api.get("/ca")?.json()?;
            Some(ca["urls"]["tsa"].as_str().map(String::from).context(
                "the server has no timestamp authority (`notario-server tsa init`); pass --tsa URL or --no-timestamp",
            )?)
        }
    };
    if tsa.as_deref().is_some_and(|u| u.to_ascii_lowercase().starts_with("https://")) {
        bail!("signtool only takes http:// timestamp URLs (the token is signed, so TLS adds nothing)");
    }
    let dir = work_dir()?;
    let result = (|| -> Result<()> {
        let cert = api.get(&format!("/sign/keys/{}/cert?format=der", c.key))?.bytes()?;
        let cert_path = dir.join(format!("{}.cer", c.key));
        std::fs::write(&cert_path, &cert)?;

        let files: Vec<&std::ffi::OsStr> = a.files.iter().map(|f| f.as_os_str()).collect();
        let mut args: Vec<&std::ffi::OsStr> =
            ["sign", "/fd", alg.as_str(), "/f"].into_iter().map(std::ffi::OsStr::new).collect();
        args.extend([cert_path.as_os_str(), "/dg".as_ref(), dir.as_os_str()]);
        args.extend(&files);
        run(&tool, &args, "sign /dg")?;

        for f in &a.files {
            let dig = dig_for(&dir, f)?;
            let name = f.file_name().unwrap_or_default().to_string_lossy().into_owned();
            let sig = sign_one(&api, c, &alg, &read_dig(&dig)?, &name)?;
            std::fs::write(format!("{}.signed", dig.display()), sig.as_bytes())?;
        }

        let mut args: Vec<&std::ffi::OsStr> = vec!["sign".as_ref(), "/di".as_ref(), dir.as_os_str()];
        args.extend(&files);
        run(&tool, &args, "sign /di")?;

        if let Some(tsa) = &tsa {
            let mut args: Vec<&std::ffi::OsStr> =
                ["timestamp", "/tr", tsa.as_str(), "/td", alg.as_str()].into_iter().map(std::ffi::OsStr::new).collect();
            args.extend(&files);
            run(&tool, &args, "timestamp")?;
        }
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&dir);
    result?;
    for f in &a.files {
        println!("signed{}: {}", if a.no_timestamp { "" } else { " and timestamped" }, f.display());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_digests() {
        assert_eq!(signed_name(Path::new("out/setup.exe.dig")), "setup.exe");
        assert_eq!(signed_name(Path::new("x")), "x");
        assert!(is_base64("q83vEjRWeJA+/w=="));
        assert!(!is_base64("not base64!"));
        assert!(!is_base64(""));
        let dir = work_dir().unwrap();
        let p = dir.join("a.exe.dig");
        std::fs::write(&p, "q83vEjRWeJA+/w==\r\n").unwrap();
        assert_eq!(read_dig(&p).unwrap(), "q83vEjRWeJA+/w==");
        std::fs::write(&p, "a".repeat(2000)).unwrap();
        assert!(read_dig(&p).is_err());
        std::fs::write(&p, "<html>").unwrap();
        assert!(read_dig(&p).is_err());
        assert_eq!(dig_for(&dir, Path::new("C/a.exe")).unwrap(), p);
        assert!(dig_for(&dir, Path::new("b.exe")).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
