//! API client commands (login, issue, list, renew, revoke, ...).

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct ClientConfig {
    pub server: Option<String>,
    pub token: Option<String>,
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

fn config_file() -> PathBuf {
    config_dir().join("config.toml")
}
pub fn root_file() -> PathBuf {
    config_dir().join("root.crt")
}

pub fn load_config() -> ClientConfig {
    let mut c: ClientConfig =
        std::fs::read_to_string(config_file()).ok().and_then(|s| toml::from_str(&s).ok()).unwrap_or_default();
    if let Ok(u) = std::env::var("NOTARIO_URL") {
        c.server = Some(u);
    }
    if let Ok(t) = std::env::var("NOTARIO_TOKEN") {
        c.token = Some(t);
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

/// Download the root certificate from the server for bootstrapping, without trusting the
/// connection: the caller must check the fingerprint.
pub fn fetch_root_unverified(server: &str) -> Result<String> {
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
            "no server configured: run `notario login --server https://ca.lan --token ...` or set NOTARIO_URL",
        )?;
        let token = c.token.context("no API token: run `notario login` or set NOTARIO_TOKEN")?;
        Api::new(&server, &token)
    }

    pub fn new(server: &str, token: &str) -> Result<Api> {
        let mut b = reqwest::blocking::Client::builder().timeout(std::time::Duration::from_secs(120));
        if let Ok(pem) = std::fs::read(root_file()) {
            b = b.add_root_certificate(reqwest::Certificate::from_pem(&pem)?);
        }
        Ok(Api { base: format!("{}/api/v1", server.trim_end_matches('/')), token: token.to_string(), http: b.build()? })
    }

    fn check(resp: reqwest::blocking::Response) -> Result<reqwest::blocking::Response> {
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

pub fn login(server: &str, token: &str, fp: Option<&str>) -> Result<()> {
    let server = server.trim_end_matches('/').to_string();
    let pem = fetch_root_unverified(&server)?;
    confirm_root(&pem, fp)?;
    std::fs::create_dir_all(config_dir())?;
    std::fs::write(root_file(), &pem)?;
    let api = Api::new(&server, token)?;
    let info: Value = api.get("/ca")?.json()?;
    save_config(&ClientConfig { server: Some(server.clone()), token: Some(token.to_string()) })?;
    println!(
        "Logged in to {server}\n  intermediate: {}\n  config: {}",
        info["intermediate"]["subject"].as_str().unwrap_or("?"),
        config_file().display()
    );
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

pub fn whoami(json_out: bool) -> Result<()> {
    let api = Api::from_config()?;
    let v: Value = api.get("/token")?.json()?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&v)?);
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

pub fn revoke(serial: &str, reason: &str) -> Result<()> {
    let api = Api::from_config()?;
    api.post(&format!("/certificates/{serial}/revoke"), &json!({ "reason": reason }))?;
    println!("Revoked {serial} ({reason}). The CRL has been updated.");
    Ok(())
}
