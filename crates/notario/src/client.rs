//! API client commands (login, issue, list, renew, revoke, ...).

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct ClientConfig {
    pub server: Option<String>,
    pub token: Option<String>,
    /// Unix time a command-line session (`login --web`) ends; None for API tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_expires_at: Option<i64>,
}

/// Prefix of command-line session tokens (`notario login --web`).
pub const CLI_TOKEN_PREFIX: &str = "notario_cli_";

pub fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

pub fn fmt_time(t: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(t)
        .ok()
        .and_then(|d| d.format(&time::format_description::well_known::Rfc3339).ok())
        .unwrap_or_else(|| t.to_string())
}

pub fn config_dir() -> PathBuf {
    if cfg!(windows)
        && let Ok(a) = std::env::var("APPDATA")
    {
        return PathBuf::from(a).join("notario");
    }
    if let Ok(x) = std::env::var("XDG_CONFIG_HOME") {
        return PathBuf::from(x).join("notario");
    }
    let home = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")).unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".config").join("notario")
}

/// The user's home directory (`HOME`, else `USERPROFILE` on Windows).
pub fn home_dir() -> Option<PathBuf> {
    ["HOME", "USERPROFILE"].iter().filter_map(std::env::var_os).find(|v| !v.is_empty()).map(PathBuf::from)
}

fn config_file() -> PathBuf {
    config_dir().join("config.toml")
}
pub fn root_file() -> PathBuf {
    config_dir().join("root.crt")
}

/// The saved configuration, without the environment overrides.
fn load_file_config() -> ClientConfig {
    std::fs::read_to_string(config_file()).ok().and_then(|s| toml::from_str(&s).ok()).unwrap_or_default()
}

/// Largest token file read.
const MAX_TOKEN_FILE: u64 = 4096;

/// Read a token from a file (one line). Warns when others may read it.
pub fn read_token_file(path: &Path) -> Result<String> {
    let meta = std::fs::metadata(path).with_context(|| format!("reading token file {}", path.display()))?;
    if meta.len() > MAX_TOKEN_FILE {
        bail!("{} is too large to be a token file", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            eprintln!("warning: {} can be read by other users: chmod 600 it", path.display());
        }
    }
    let token = std::fs::read_to_string(path).with_context(|| format!("reading token file {}", path.display()))?;
    let token = token.trim();
    if token.is_empty() || token.chars().any(|c| c.is_whitespace() || c.is_control()) {
        bail!("{} does not hold a single token", path.display());
    }
    Ok(token.to_string())
}

/// The saved configuration; `NOTARIO_URL` and `NOTARIO_TOKEN` (or `NOTARIO_TOKEN_FILE`)
/// override it.
pub fn load_config() -> ClientConfig {
    let mut c = load_file_config();
    if let Ok(u) = std::env::var("NOTARIO_URL") {
        c.server = Some(u);
    }
    if let Ok(t) = std::env::var("NOTARIO_TOKEN") {
        c.token = Some(t);
        c.token_expires_at = None;
    } else if let Some(f) = std::env::var_os("NOTARIO_TOKEN_FILE") {
        match read_token_file(Path::new(&f)) {
            Ok(t) => {
                c.token = Some(t);
                c.token_expires_at = None;
            }
            Err(e) => eprintln!("warning: NOTARIO_TOKEN_FILE ignored: {e:#}"),
        }
    }
    c
}

fn save_config(c: &ClientConfig) -> Result<()> {
    std::fs::create_dir_all(config_dir())?;
    let path = config_file();
    std::fs::write(&path, toml::to_string_pretty(c)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Make aws-lc-rs the process-wide rustls provider, once: it offers the hybrid post-quantum key
/// exchange X25519MLKEM768 first. reqwest is built without a provider and panics without one.
pub fn ensure_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// Download the root certificate from the server for bootstrapping, without trusting the
/// connection: the caller must check the fingerprint.
pub fn fetch_root_unverified(server: &str) -> Result<String> {
    ensure_provider();
    let client = reqwest::blocking::Client::builder().danger_accept_invalid_certs(true).build()?;
    let url = format!("{}/ca/root.crt", server.trim_end_matches('/'));
    let pem = client
        .get(&url)
        .send()
        .and_then(|r| r.error_for_status())
        .with_context(|| format!("downloading {url}"))?
        .text()?;
    notario_core::inspect::parse_pem(&pem).context("server did not return a certificate")?;
    Ok(pem)
}

pub fn fingerprint(pem: &str) -> Result<String> {
    Ok(notario_core::inspect::parse_pem(pem)?.sha256)
}

fn normalize_fp(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_hexdigit()).collect::<String>().to_ascii_uppercase()
}

/// Check a downloaded root against an expected fingerprint, or ask the user.
pub fn confirm_root(pem: &str, expected: Option<&str>) -> Result<()> {
    let fp = fingerprint(pem)?;
    let info = notario_core::inspect::parse_pem(pem)?;
    match expected {
        Some(e) if normalize_fp(e) == normalize_fp(&fp) => Ok(()),
        Some(e) => bail!("root fingerprint mismatch!\n  got      {fp}\n  expected {e}"),
        None => {
            eprintln!("Root CA: {}\nSHA-256: {fp}", info.subject);
            eprint!(
                "Compare this fingerprint with the one shown on the server (notario-server status). Trust it? [y/N] "
            );
            let mut line = String::new();
            std::io::stdin().read_line(&mut line)?;
            if line.trim().eq_ignore_ascii_case("y") || line.trim().eq_ignore_ascii_case("yes") {
                Ok(())
            } else {
                bail!("aborted")
            }
        }
    }
}

pub struct Api {
    base: String,
    token: String,
    http: reqwest::blocking::Client,
}

impl Api {
    pub fn from_config() -> Result<Api> {
        let c = load_config();
        let server = c.server.context(
            "no server configured: run `notario login --server https://ca.lan --web` (or --token ...) or set NOTARIO_URL",
        )?;
        let token = c.token.context("not logged in: run `notario login --web`, or set NOTARIO_TOKEN")?;
        if token.starts_with(CLI_TOKEN_PREFIX) && c.token_expires_at.is_some_and(|t| t <= now()) {
            bail!("your command-line session has expired: run `notario login --web`");
        }
        Api::new(&server, &token)
    }

    pub fn new(server: &str, token: &str) -> Result<Api> {
        ensure_provider();
        let mut b = reqwest::blocking::Client::builder().timeout(std::time::Duration::from_secs(120));
        // NOTARIO_CA_FILE (e.g. /etc/notario/root.crt for system jobs) wins over the root
        // pinned at login. reqwest trusts only its built-in roots otherwise.
        if let Some(f) = std::env::var_os("NOTARIO_CA_FILE") {
            let pem = std::fs::read(&f).with_context(|| format!("reading NOTARIO_CA_FILE {}", f.to_string_lossy()))?;
            b = b.add_root_certificate(
                reqwest::Certificate::from_pem(&pem).context("NOTARIO_CA_FILE is not a PEM certificate")?,
            );
        } else if let Ok(pem) = std::fs::read(root_file()) {
            b = b.add_root_certificate(reqwest::Certificate::from_pem(&pem)?);
        }
        Ok(Api { base: format!("{}/api/v1", server.trim_end_matches('/')), token: token.to_string(), http: b.build()? })
    }

    /// The server's base URL (`https://ca.lan`).
    pub fn server(&self) -> &str {
        self.base.trim_end_matches("/api/v1")
    }

    /// The API from `--token-file` when given, else from the saved login and environment.
    pub fn with_token_file(token_file: Option<&Path>) -> Result<Api> {
        match token_file {
            Some(f) => {
                let server = load_config()
                    .server
                    .context("no server configured: set NOTARIO_URL or run `notario login --server …`")?;
                Api::new(&server, &read_token_file(f)?)
            }
            None => Api::from_config(),
        }
    }

    pub(crate) fn check(resp: reqwest::blocking::Response) -> Result<reqwest::blocking::Response> {
        if resp.status().is_success() {
            return Ok(resp);
        }
        let status = resp.status();
        let body = resp.text().unwrap_or_default();
        let msg = serde_json::from_str::<Value>(&body)
            .ok()
            .and_then(|v| v["error"].as_str().map(String::from))
            .unwrap_or(body);
        bail!("server returned {status}: {msg}")
    }

    pub fn get(&self, path: &str) -> Result<reqwest::blocking::Response> {
        Self::check(
            self.http
                .get(format!("{}{path}", self.base))
                .bearer_auth(&self.token)
                .send()
                .context("contacting the CA server")?,
        )
    }

    pub fn get_query(&self, path: &str, query: &[(&str, String)]) -> Result<reqwest::blocking::Response> {
        Self::check(
            self.http
                .get(format!("{}{path}", self.base))
                .query(query)
                .bearer_auth(&self.token)
                .send()
                .context("contacting the CA server")?,
        )
    }

    /// POST without a token and without turning error statuses into errors (device flow).
    fn post_anonymous(&self, path: &str, body: &Value) -> Result<reqwest::blocking::Response> {
        self.http.post(format!("{}{path}", self.base)).json(body).send().context("contacting the CA server")
    }

    pub fn post(&self, path: &str, body: &Value) -> Result<reqwest::blocking::Response> {
        Self::check(
            self.http
                .post(format!("{}{path}", self.base))
                .bearer_auth(&self.token)
                .json(body)
                .send()
                .context("contacting the CA server")?,
        )
    }
}

/// The server to log in to: `--server`, else the saved one.
fn login_server(server: Option<&str>) -> Result<String> {
    let s = match server {
        Some(s) => s.to_string(),
        None => load_config().server.context("no server configured: pass --server https://ca.lan")?,
    };
    Ok(s.trim_end_matches('/').to_string())
}

/// Download and pin the server's root, unless it is already pinned for this server (and no
/// fingerprint was given to check against).
fn pin_root(server: &str, fp: Option<&str>) -> Result<()> {
    let saved = load_file_config();
    let same = saved.server.as_deref().map(|s| s.trim_end_matches('/')) == Some(server);
    if same && fp.is_none() && root_file().exists() {
        return Ok(());
    }
    let pem = fetch_root_unverified(server)?;
    confirm_root(&pem, fp)?;
    std::fs::create_dir_all(config_dir())?;
    std::fs::write(root_file(), &pem)?;
    Ok(())
}

/// Log in with an API token.
pub fn login(server: Option<&str>, token: &str, fp: Option<&str>) -> Result<()> {
    let server = login_server(server)?;
    pin_root(&server, fp)?;
    let api = Api::new(&server, token)?;
    let info: Value = api.get("/ca")?.json()?;
    save_config(&ClientConfig {
        server: Some(server.clone()),
        token: Some(token.to_string()),
        token_expires_at: None,
    })?;
    println!(
        "Logged in to {server}\n  intermediate: {}\n  config: {}",
        info["intermediate"]["subject"].as_str().unwrap_or("?"),
        config_file().display()
    );
    Ok(())
}

/// This machine's name, shown on the approval page.
pub fn hostname() -> String {
    for var in ["COMPUTERNAME", "HOSTNAME"] {
        if let Ok(h) = std::env::var(var)
            && !h.trim().is_empty()
        {
            return h.trim().to_string();
        }
    }
    for f in ["/etc/hostname", "/proc/sys/kernel/hostname"] {
        if let Ok(h) = std::fs::read_to_string(f)
            && !h.trim().is_empty()
        {
            return h.trim().to_string();
        }
    }
    "unknown".into()
}

/// Log in through the browser: the server shows a code, the user approves it on `/device`
/// and this gets a command-line session token.
pub fn login_web(server: Option<&str>, fp: Option<&str>, hours: Option<u32>) -> Result<()> {
    let server = login_server(server)?;
    pin_root(&server, fp)?;
    let api = Api::new(&server, "")?;
    let resp = api.post_anonymous("/device", &json!({ "client": hostname(), "hours": hours }))?;
    let start: Value = Api::check(resp)?.json()?;
    let device_code = start["device_code"].as_str().context("server sent no device code")?.to_string();
    let user_code = start["user_code"].as_str().unwrap_or("?");
    let expires_in = start["expires_in"].as_u64().unwrap_or(600);
    let mut interval = start["interval"].as_u64().unwrap_or(5).clamp(1, 60);
    let url = start["verification_uri_complete"].as_str().or(start["verification_uri"].as_str()).unwrap_or("");
    eprintln!("Open this page in a browser, log in and approve the request:\n\n  {url}\n");
    eprintln!("Check that the page shows the code {user_code}. It expires in {} minutes.", expires_in.div_ceil(60));
    eprintln!("Waiting for approval…");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(expires_in + 5);
    let ok = loop {
        if std::time::Instant::now() > deadline {
            bail!("the code expired before it was approved; run `notario login --web` again");
        }
        std::thread::sleep(std::time::Duration::from_secs(interval));
        let resp = api.post_anonymous("/device/token", &json!({ "device_code": device_code }))?;
        let status = resp.status();
        let body: Value = resp.json().unwrap_or(Value::Null);
        if status.is_success() {
            break body;
        }
        match body["error"].as_str() {
            Some("authorization_pending") => {}
            Some("slow_down") => interval += 5,
            Some("access_denied") => bail!("the login was denied in the browser"),
            Some("expired_token") => bail!("the code expired or was already used; run `notario login --web` again"),
            _ => bail!(
                "server returned {status}: {}",
                body["error_description"].as_str().or(body["error"].as_str()).unwrap_or("unexpected answer")
            ),
        }
    };
    let token = ok["access_token"].as_str().context("server sent no token")?.to_string();
    let expires_at = now() + ok["expires_in"].as_i64().unwrap_or(0);
    save_config(&ClientConfig {
        server: Some(server.clone()),
        token: Some(token),
        token_expires_at: Some(expires_at),
    })?;
    println!(
        "Logged in to {server} as {} until {}\n  config: {}",
        ok["user"].as_str().unwrap_or("?"),
        fmt_time(expires_at),
        config_file().display()
    );
    Ok(())
}

/// End the command-line session on the server (if it is one) and forget the token.
pub fn logout() -> Result<()> {
    let mut c = load_file_config();
    let Some(token) = c.token.take() else {
        println!("Not logged in.");
        return Ok(());
    };
    if token.starts_with(CLI_TOKEN_PREFIX) {
        match c.server.as_deref().map(|s| Api::new(s, &token).and_then(|a| a.post("/logout", &json!({})))) {
            Some(Ok(_)) => println!("Ended the command-line session on {}.", c.server.as_deref().unwrap_or("")),
            Some(Err(e)) => eprintln!("warning: could not end the session on the server ({e:#}); it ends on its own"),
            None => {}
        }
    } else {
        println!("The API token itself still works; delete it in the web UI under Tokens if you no longer need it.");
    }
    c.token_expires_at = None;
    save_config(&c)?;
    println!("Removed the token from {}", config_file().display());
    Ok(())
}

fn safe_name(cn: &str) -> String {
    let s: String = cn
        .trim_start_matches("*.")
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || "._-".contains(c) { c } else { '_' })
        .collect();
    if s.is_empty() { "cert".into() } else { s }
}

fn write_secret(path: &Path, data: &str) -> Result<()> {
    std::fs::write(path, data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Write the files of an issue response; returns the base file name.
fn save_issued(api: &Api, resp: &Value, out: &Path, pfx_password: Option<&str>) -> Result<()> {
    std::fs::create_dir_all(out)?;
    let cert = &resp["certificate"];
    let name = safe_name(cert["common_name"].as_str().unwrap_or("cert"));
    let w = |file: String, key: &str| -> Result<PathBuf> {
        let p = out.join(file);
        std::fs::write(&p, resp[key].as_str().unwrap_or_default())?;
        Ok(p)
    };
    let mut written = vec![
        w(format!("{name}.crt"), "certificate_pem")?,
        w(format!("{name}.fullchain.crt"), "fullchain_pem")?,
        w("chain.crt".into(), "chain_pem")?,
    ];
    if let Some(k) = resp["private_key"].as_str() {
        let p = out.join(format!("{name}.key"));
        write_secret(&p, k)?;
        written.push(p);
    }
    if let Some(pw) = pfx_password {
        let serial = cert["serial"].as_str().unwrap_or_default();
        let bytes = api
            .post(&format!("/certificates/{serial}/pfx"), &json!({"password": pw, "include_root": true}))?
            .bytes()?;
        let p = out.join(format!("{name}.pfx"));
        std::fs::write(&p, &bytes)?;
        written.push(p);
    }
    println!(
        "Issued {} (serial {}), valid until {}",
        cert["common_name"].as_str().unwrap_or("?"),
        cert["serial"].as_str().unwrap_or("?"),
        cert["not_after"].as_str().unwrap_or("?")
    );
    for p in written {
        println!("  {}", p.display());
    }
    Ok(())
}

pub struct IssueArgs {
    pub name: String,
    pub sans: Vec<String>,
    pub profile: String,
    pub days: Option<u32>,
    pub key_type: Option<String>,
    pub org: Option<String>,
    pub client_auth: bool,
    pub out: PathBuf,
    pub pfx_password: Option<String>,
}

pub fn issue(a: IssueArgs) -> Result<()> {
    let api = Api::from_config()?;
    let mut sans = a.sans.clone();
    if a.profile.starts_with("tls-server") || a.profile == "server" {
        sans.insert(0, a.name.clone());
    }
    let mut body = json!({ "profile": a.profile, "common_name": a.name, "sans": sans, "client_auth": a.client_auth });
    if let Some(d) = a.days {
        body["days"] = json!(d);
    }
    if let Some(k) = a.key_type {
        body["key_type"] = json!(k);
    }
    if let Some(o) = a.org {
        body["organization"] = json!(o);
    }
    let resp: Value = api.post("/certificates", &body)?.json()?;
    save_issued(&api, &resp, &a.out, a.pfx_password.as_deref())
}

pub fn sign_csr(csr: &Path, profile: &str, days: Option<u32>, sans: Vec<String>, out: &Path) -> Result<()> {
    let api = Api::from_config()?;
    let pem = std::fs::read_to_string(csr)?;
    let mut body = json!({ "profile": profile, "csr": pem, "sans": sans });
    if let Some(d) = days {
        body["days"] = json!(d);
    }
    let resp: Value = api.post("/certificates", &body)?.json()?;
    save_issued(&api, &resp, out, None)
}

pub fn list(status: Option<String>, q: Option<String>, json_out: bool) -> Result<()> {
    let api = Api::from_config()?;
    let mut path = String::from("/certificates?limit=1000");
    if let Some(s) = status {
        path.push_str(&format!("&status={s}"));
    }
    if let Some(q) = q {
        path.push_str(&format!("&q={}", q.replace(' ', "%20")));
    }
    let certs: Vec<Value> = api.get(&path)?.json()?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&certs)?);
        return Ok(());
    }
    println!("{:<34} {:<12} {:<10} {:<11} NAME", "SERIAL", "PROFILE", "STATUS", "EXPIRES");
    for c in certs {
        println!(
            "{:<34} {:<12} {:<10} {:<11} {}",
            c["serial"].as_str().unwrap_or(""),
            c["profile"].as_str().unwrap_or(""),
            c["status"].as_str().unwrap_or(""),
            c["not_after"].as_str().unwrap_or("").get(..10).unwrap_or(""),
            c["common_name"].as_str().unwrap_or("")
        );
    }
    Ok(())
}

pub fn show(serial: &str) -> Result<()> {
    let api = Api::from_config()?;
    let v: Value = api.get(&format!("/certificates/{serial}"))?.json()?;
    let mut v2 = v.clone();
    v2.as_object_mut().map(|o| o.remove("certificate_pem"));
    println!("{}", serde_json::to_string_pretty(&v2)?);
    Ok(())
}

pub fn fetch(serial: &str, out: &Path) -> Result<()> {
    let api = Api::from_config()?;
    let v: Value = api.get(&format!("/certificates/{serial}"))?.json()?;
    let name = safe_name(v["common_name"].as_str().unwrap_or("cert"));
    std::fs::create_dir_all(out)?;
    for (file, path) in [
        ("cert.pem", format!("{name}.crt")),
        ("fullchain.pem", format!("{name}.fullchain.crt")),
        ("chain.pem", "chain.crt".into()),
    ] {
        std::fs::write(out.join(&path), api.get(&format!("/certificates/{serial}/{file}"))?.text()?)?;
        println!("  {}", out.join(path).display());
    }
    if v["has_key"].as_bool() == Some(true) {
        let p = out.join(format!("{name}.key"));
        write_secret(&p, &api.get(&format!("/certificates/{serial}/key.pem"))?.text()?)?;
        println!("  {}", p.display());
    }
    Ok(())
}

pub fn renew(serial: &str, days: Option<u32>, out: &Path) -> Result<()> {
    let api = Api::from_config()?;
    let body = match days {
        Some(d) => json!({ "days": d }),
        None => json!({}),
    };
    let resp: Value = api.post(&format!("/certificates/{serial}/renew"), &body)?.json()?;
    save_issued(&api, &resp, out, None)
}

pub fn endpoints(problems: bool, json_out: bool) -> Result<()> {
    let api = Api::from_config()?;
    let q = if problems { vec![("problems", "true".to_string())] } else { vec![] };
    let rows: Vec<Value> = api.get_query("/endpoints", &q)?.json()?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&rows)?);
        return Ok(());
    }
    println!("{:<32} {:<14} {:<34} DETAIL", "ENDPOINT", "STATUS", "SERIAL");
    for e in &rows {
        let mut status = e["status"].as_str().unwrap_or("not scanned").to_string();
        if e["muted"].as_bool() == Some(true) {
            status.push_str(" (muted)");
        }
        println!(
            "{:<32} {:<14} {:<34} {}",
            e["endpoint"].as_str().unwrap_or(""),
            status,
            e["serial"].as_str().unwrap_or("-"),
            e["detail"].as_str().unwrap_or("")
        );
    }
    if problems && rows.is_empty() {
        println!("(no endpoints need attention)");
    }
    Ok(())
}

pub fn external_list(expiring: Option<u32>, json_out: bool) -> Result<()> {
    let api = Api::from_config()?;
    let q: Vec<(&str, String)> = expiring.map(|d| vec![("expiring", d.to_string())]).unwrap_or_default();
    let rows: Vec<Value> = api.get_query("/external", &q)?.json()?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&rows)?);
        return Ok(());
    }
    println!("{:<10} {:<40} {:<36} NAMES", "DAYS LEFT", "SUBJECT", "ISSUER");
    for x in &rows {
        let mut days = x["days_left"].as_i64().map(|d| d.to_string()).unwrap_or_default();
        if x["muted"].as_bool() == Some(true) {
            days.push_str(" (m)");
        }
        let names: Vec<&str> =
            x["names"].as_array().map(|a| a.iter().filter_map(|n| n.as_str()).collect()).unwrap_or_default();
        println!(
            "{:<10} {:<40} {:<36} {}",
            days,
            x["subject"].as_str().unwrap_or(""),
            x["issuer"].as_str().unwrap_or(""),
            names.join(", ")
        );
    }
    if rows.is_empty() {
        println!("(none)");
    }
    Ok(())
}

pub fn external_import(file: &std::path::Path, note: &str) -> Result<()> {
    let meta = std::fs::metadata(file).with_context(|| format!("reading {}", file.display()))?;
    anyhow::ensure!(meta.len() <= 64 * 1024, "{} is larger than 64 KiB: not a certificate", file.display());
    let pem = std::fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?;
    let api = Api::from_config()?;
    let x: Value = api.post("/external", &json!({ "pem": pem, "note": note }))?.json()?;
    println!(
        "Tracking {} (issuer {}), expires {} ({} days left).",
        x["subject"].as_str().unwrap_or(""),
        x["issuer"].as_str().unwrap_or(""),
        x["not_after"].as_str().unwrap_or(""),
        x["days_left"].as_i64().unwrap_or_default()
    );
    Ok(())
}

pub fn whoami(json_out: bool) -> Result<()> {
    let api = Api::from_config()?;
    let v: Value = api.get("/token")?.json()?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&v)?);
        return Ok(());
    }
    if v["kind"] == "session" {
        println!("User:      {} (command-line session)", v["user"].as_str().unwrap_or(""));
        println!("Rights:    {}", v["summary"].as_str().unwrap_or(""));
        if v["needs_mfa"] == true {
            println!("           Administrator rights need a second factor: approve from a web session with 2FA.");
        }
        println!("Expires:   {}", v["expires_at"].as_str().unwrap_or("?"));
        return Ok(());
    }
    let list = |k: &str| match v[k].as_array() {
        Some(a) => a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", "),
        None => "any".into(),
    };
    println!("Token:     {}", v["name"].as_str().unwrap_or(""));
    println!("Scopes:    {}", list("scopes").replace('*', "everything"));
    println!("Profiles:  {}", list("profiles"));
    println!("Names:     {}", list("name_patterns"));
    println!(
        "Max days:  {}",
        v["max_days"].as_u64().map(|d| d.to_string()).unwrap_or_else(|| "profile maximum".into())
    );
    println!("Expires:   {}", v["expires_at"].as_str().unwrap_or("never"));
    if let Some(team) = v["team"].as_str() {
        println!("Team:      {team} ({})", v["team_policy"]["summary"].as_str().unwrap_or(""));
        println!("           The team's limits apply on top of the token's.");
    }
    Ok(())
}

pub struct AuditArgs {
    pub since: Option<String>,
    pub action: Option<String>,
    pub actor: Option<String>,
    pub target: Option<String>,
    pub limit: u32,
    pub json: bool,
}

pub fn audit(a: AuditArgs) -> Result<()> {
    let api = Api::from_config()?;
    let mut q: Vec<(&str, String)> = vec![("limit", a.limit.to_string())];
    for (k, v) in [("since", a.since), ("action", a.action), ("actor", a.actor), ("target", a.target)] {
        if let Some(v) = v {
            q.push((k, v));
        }
    }
    let events: Vec<Value> = api.get_query("/audit", &q)?.json()?;
    if a.json {
        println!("{}", serde_json::to_string_pretty(&events)?);
        return Ok(());
    }
    println!("{:<20} {:<24} {:<22} {:<34} DETAIL", "TIME", "ACTION", "ACTOR", "TARGET");
    for e in events.iter().rev() {
        let mut action = e["action"].as_str().unwrap_or("").to_string();
        if let Some(o) = e["outcome"].as_str().filter(|o| *o != "ok") {
            action = format!("{action} [{o}]");
        }
        let detail = match &e["detail"] {
            Value::Object(m) => m
                .iter()
                .map(|(k, v)| format!("{k}={}", v.as_str().map(String::from).unwrap_or_else(|| v.to_string())))
                .collect::<Vec<_>>()
                .join(" "),
            _ => String::new(),
        };
        println!(
            "{:<20} {:<24} {:<22} {:<34} {}",
            e["time"].as_str().unwrap_or("").replace('T', " ").trim_end_matches('Z'),
            action,
            e["actor"].as_str().unwrap_or(""),
            e["target"].as_str().unwrap_or("-"),
            detail
        );
    }
    Ok(())
}

pub fn revoke(serial: &str, reason: &str, compromised_at: Option<&str>) -> Result<()> {
    let api = Api::from_config()?;
    let mut body = json!({ "reason": reason });
    if let Some(t) = compromised_at {
        body["compromised_at"] = json!(t);
    }
    api.post(&format!("/certificates/{serial}/revoke"), &body)?;
    println!("Revoked {serial} ({reason}). The CRL has been updated.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_files() {
        let dir = std::env::temp_dir().join(format!("notario-token-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ok = dir.join("ok");
        std::fs::write(&ok, "notario_abc123\n").unwrap();
        assert_eq!(read_token_file(&ok).unwrap(), "notario_abc123");
        let two = dir.join("two");
        std::fs::write(&two, "notario_a notario_b\n").unwrap();
        assert!(read_token_file(&two).is_err());
        let empty = dir.join("empty");
        std::fs::write(&empty, "\n").unwrap();
        assert!(read_token_file(&empty).is_err());
        let big = dir.join("big");
        std::fs::write(&big, "a".repeat(5000)).unwrap();
        assert!(read_token_file(&big).is_err());
        assert!(read_token_file(&dir.join("missing")).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
}
