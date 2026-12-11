//! Unauthenticated endpoints: CA certificates, CRL, installers, docs, skill, downloads.

use crate::keystore::SshCaKind;
use crate::state::AppState;
use crate::web::{Ctx, render};
use askama::Template;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use std::io::Write;

/// Values substituted into installers, docs and the skill.
pub struct DocVars {
    pub http_base: String,
    pub https_base: String,
    pub root_name: String,
    pub root_sha256: String,
    pub root_sha256_plain: String,
    pub root_sha1: String,
    pub intermediate_sha1: String,
    pub acme_directory: String,
    pub eab_required: String,
    pub allowed_suffixes: String,
    pub acme_days: u32,
    pub dns_resolvers: String,
    /// `SHA256:…` of the SSH CAs, or "not set up".
    pub ssh_user_fp: String,
    pub ssh_host_fp: String,
    pub ssh_user_hours: u32,
    pub ssh_user_max_hours: u32,
    pub ssh_host_days: u32,
    /// Whether this server answers timestamp requests, and the TSA URL the code-signing page
    /// uses: this server's `/tsa`, or a public TSA when there is none.
    pub tsa_local: bool,
    pub tsa_url: String,
}

impl DocVars {
    pub fn new(state: &AppState) -> Self {
        let sha = state.root_sha256();
        let a = &state.cfg.acme;
        DocVars {
            http_base: state.cfg.http_base(),
            https_base: state.cfg.https_base(),
            root_name: state.root_name(),
            root_sha256_plain: sha.replace(':', "").to_ascii_lowercase(),
            root_sha256: sha,
            root_sha1: state.root_thumbprint(),
            intermediate_sha1: notario_core::inspect::sha1_thumbprint(state.ca.cert_der()),
            acme_directory: format!("{}/acme/directory", state.cfg.https_base()),
            eab_required: if a.require_eab { "yes".into() } else { "no".into() },
            allowed_suffixes: if a.allowed_suffixes.is_empty() {
                "any DNS name".into()
            } else {
                a.allowed_suffixes.iter().map(|s| format!("`*.{s}`")).collect::<Vec<_>>().join(", ")
                    + if a.allow_ip_identifiers { ", private IP addresses" } else { "" }
            },
            acme_days: a.cert_days,
            dns_resolvers: if a.dns_resolvers.is_empty() {
                "system resolver".into()
            } else {
                a.dns_resolvers.join(", ")
            },
            tsa_local: state.tsa.is_some(),
            tsa_url: if state.tsa.is_some() {
                format!("{}/tsa", state.cfg.http_base())
            } else {
                "http://timestamp.digicert.com".into()
            },
            ssh_user_fp: state.ssh.user.as_ref().map_or_else(|| "not set up".into(), |c| c.fingerprint()),
            ssh_host_fp: state.ssh.host.as_ref().map_or_else(|| "not set up".into(), |c| c.fingerprint()),
            ssh_user_hours: state.cfg.ssh.user_hours,
            ssh_user_max_hours: state.cfg.ssh.user_max_hours,
            ssh_host_days: state.cfg.ssh.host_days,
        }
    }
}

macro_rules! text_template {
    ($name:ident, $path:literal) => {
        #[derive(Template)]
        #[template(path = $path, escape = "none")]
        pub struct $name<'a> {
            pub v: &'a DocVars,
        }
    };
}

text_template!(LinuxSh, "install/linux.sh");
text_template!(WindowsPs1, "install/windows.ps1");
text_template!(SkillMd, "skill/SKILL.md");
text_template!(TrustMd, "skill/trust.md");
text_template!(ApiMd, "skill/api.md");
text_template!(SshMd, "skill/ssh.md");
text_template!(AcmeMd, "skill/acme.md");
text_template!(ServicesMd, "skill/services.md");
text_template!(CodeSigningMd, "skill/code-signing.md");
text_template!(IssueSh, "skill/issue-cert.sh");
text_template!(IssuePs1, "skill/issue-cert.ps1");

/// Documentation topics: (slug, label).
pub const TOPICS: &[(&str, &str)] = &[
    ("overview", "Overview"),
    ("trust", "Trust the CA"),
    ("services", "Configure services"),
    ("acme", "ACME"),
    ("code-signing", "Code signing"),
    ("ssh", "SSH certificates"),
    ("api", "REST API"),
];

pub fn doc_markdown(slug: &str, v: &DocVars) -> Option<String> {
    let r = match slug {
        "overview" => SkillMd { v }.render(),
        "trust" => TrustMd { v }.render(),
        "services" => ServicesMd { v }.render(),
        "acme" => AcmeMd { v }.render(),
        "code-signing" => CodeSigningMd { v }.render(),
        "api" => ApiMd { v }.render(),
        "ssh" => SshMd { v }.render(),
        _ => return None,
    };
    r.ok()
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/ca/root.crt", get(root_pem))
        .route("/ca/root.pem", get(root_pem))
        .route("/ca/root.der", get(root_der))
        .route("/ca/root.cer", get(root_der))
        .route("/ca/intermediate.crt", get(int_pem))
        .route("/ca/intermediate.pem", get(int_pem))
        .route("/ca/intermediate.der", get(int_der))
        .route("/ca/chain.pem", get(chain_pem))
        .route("/ca/tsa.crt", get(tsa_cert))
        .route(
            "/tsa",
            axum::routing::post(timestamp).layer(axum::extract::DefaultBodyLimit::max(notario_core::tsa::MAX_REQUEST)),
        )
        .route("/ca/ocsp.crt", get(ocsp_cert))
        .route(
            "/ocsp",
            axum::routing::post(crate::ocsp::post)
                .layer(axum::extract::DefaultBodyLimit::max(notario_core::ocsp::MAX_REQUEST)),
        )
        .route("/ocsp/{*request}", get(crate::ocsp::get))
        .route("/crl/intermediate.crl", get(crl_der))
        .route("/crl/intermediate.pem", get(crl_pem))
        .route("/ssh/user_ca.pub", get(|s| ssh_ca_pub(s, SshCaKind::User)))
        .route("/ssh/host_ca.pub", get(|s| ssh_ca_pub(s, SshCaKind::Host)))
        .route("/ssh/krl", get(ssh_krl))
        .route("/ssh/known_hosts", get(ssh_known_hosts))
        .route("/install", get(install_page))
        .route("/install/linux.sh", get(linux_sh))
        .route("/install/windows.ps1", get(windows_ps1))
        .route("/docs", get(|| async { Redirect::to("/docs/overview") }))
        .route("/docs/{topic}", get(docs_page))
        .route("/skill/notario.zip", get(skill_zip))
        .route("/downloads/{file}", get(download))
        .route(
            "/static/app.css",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/css; charset=utf-8"), (header::CACHE_CONTROL, "max-age=3600")],
                    include_str!("../static/app.css"),
                )
            }),
        )
        .route(
            "/static/app.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8"), (header::CACHE_CONTROL, "max-age=3600")],
                    include_str!("../static/app.js"),
                )
            }),
        )
        .route("/health", get(|| async { "ok" }))
}

fn file(content_type: &'static str, name: &str, body: impl IntoResponse) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type.to_string()),
            (header::CONTENT_DISPOSITION, format!("inline; filename=\"{name}\"")),
        ],
        body,
    )
        .into_response()
}

async fn root_pem(State(s): State<AppState>) -> Response {
    file("application/x-pem-file", "notario-root.crt", s.root_pem.clone())
}
async fn root_der(State(s): State<AppState>) -> Response {
    file("application/pkix-cert", "notario-root.cer", s.root_der.clone())
}
async fn int_pem(State(s): State<AppState>) -> Response {
    file("application/x-pem-file", "notario-intermediate.crt", s.intermediate_pem().to_string())
}
async fn int_der(State(s): State<AppState>) -> Response {
    file("application/pkix-cert", "notario-intermediate.cer", s.ca.cert_der().to_vec())
}
async fn chain_pem(State(s): State<AppState>) -> Response {
    file("application/x-pem-file", "notario-chain.pem", s.chain_pem())
}
/// The timestamp authority's certificate, for verifiers of tokens issued without `certReq`.
async fn tsa_cert(State(s): State<AppState>) -> Response {
    match &s.tsa {
        Some(t) => file("application/x-pem-file", "notario-tsa.crt", notario_core::export::cert_pem(t.cert_der())),
        None => (StatusCode::NOT_FOUND, "the timestamp authority is not set up\n").into_response(),
    }
}

/// The OCSP responder's certificate. Responses carry it; this is for people checking it.
async fn ocsp_cert(State(s): State<AppState>) -> Response {
    match &s.ocsp {
        Some(r) => file("application/x-pem-file", "notario-ocsp.crt", notario_core::export::cert_pem(r.cert_der())),
        None => (StatusCode::NOT_FOUND, "the OCSP responder is not set up\n").into_response(),
    }
}

/// RFC 3161 over HTTP (section 3.4): a DER `TimeStampReq` in, a DER `TimeStampResp` out. Bad
/// requests still get a 200 with a rejection inside, as the RFC asks; only transport
/// problems (wrong content type, too large, no TSA) are HTTP errors.
async fn timestamp(State(s): State<AppState>, headers: axum::http::HeaderMap, body: axum::body::Bytes) -> Response {
    use notario_core::tsa::{Outcome, REQUEST_CONTENT_TYPE, RESPONSE_CONTENT_TYPE};
    if s.tsa.is_none() {
        return (StatusCode::SERVICE_UNAVAILABLE, "the timestamp authority is not set up\n").into_response();
    }
    let ct = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
    if !ct.split(';').next().unwrap_or("").trim().eq_ignore_ascii_case(REQUEST_CONTENT_TYPE) {
        return (StatusCode::UNSUPPORTED_MEDIA_TYPE, format!("send a DER TimeStampReq as {REQUEST_CONTENT_TYPE}\n"))
            .into_response();
    }
    // A token key can be slow; don't let a flood of requests queue up on it unbounded.
    let Ok(_slot) = s.tsa_slots.acquire().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let st = s.clone();
    let answered = tokio::task::spawn_blocking(move || {
        let tsa = st.tsa.as_ref().expect("checked above");
        tsa.respond(&body, time::OffsetDateTime::now_utc())
    })
    .await;
    let (der, outcome) = match answered {
        Ok(r) => r,
        Err(e) => {
            tracing::error!("timestamp task failed: {e}");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let label = match &outcome {
        Outcome::Granted { serial } => {
            tracing::debug!("timestamp {serial} granted");
            "granted"
        }
        Outcome::Rejected(r) => {
            if r.failure == notario_core::tsa::Failure::SystemFailure {
                tracing::error!("timestamp refused: {}", r.message);
            } else {
                tracing::debug!("timestamp refused ({}): {}", r.failure.as_str(), r.message);
            }
            r.failure.as_str()
        }
    };
    crate::metrics::inc("notario_timestamps_total", &[("outcome", label)]);
    ([(header::CONTENT_TYPE, RESPONSE_CONTENT_TYPE)], der).into_response()
}

async fn crl_der(State(s): State<AppState>) -> Result<Response, crate::error::ServiceError> {
    Ok(file("application/pkix-crl", "intermediate.crl", s.current_crl().await?))
}
async fn crl_pem(State(s): State<AppState>) -> Result<Response, crate::error::ServiceError> {
    Ok(file("application/x-pem-file", "intermediate.crl.pem", notario_core::export::crl_pem(&s.current_crl().await?)))
}

/// An SSH CA public key, one line: for `TrustedUserCAKeys` (user CA) or an `@cert-authority`
/// line in known_hosts (host CA).
async fn ssh_ca_pub(State(s): State<AppState>, kind: SshCaKind) -> Response {
    match s.ssh.get(kind) {
        Some(ca) => {
            let comment = format!("notario-ssh-{}-ca@{}", kind.as_str(), s.cfg.hostname);
            let name = format!("notario-ssh-{}-ca.pub", kind.as_str());
            file("text/plain; charset=utf-8", &name, format!("{}\n", ca.public_line(&comment)))
        }
        None => (
            StatusCode::NOT_FOUND,
            format!("The SSH {} CA is not set up on this server (notario-server ssh init).\n", kind.as_str()),
        )
            .into_response(),
    }
}

/// The key revocation list for sshd's `RevokedKeys` (and clients' `RevokedHostKeys`).
async fn ssh_krl(State(s): State<AppState>) -> Response {
    if s.ssh.user.is_none() && s.ssh.host.is_none() {
        return (StatusCode::NOT_FOUND, "No SSH CA is set up on this server (notario-server ssh init).\n")
            .into_response();
    }
    match crate::ssh::current_krl(&s).await {
        Ok(k) => {
            let mut r = file("application/octet-stream", "notario.krl", k.krl);
            if let Ok(v) = axum::http::HeaderValue::from_str(&format!("\"krl-{}\"", k.version)) {
                r.headers_mut().insert(header::ETAG, v);
            }
            r
        }
        Err(e) => e.into_response(),
    }
}

/// An `@cert-authority` line for `/etc/ssh/ssh_known_hosts`: clients trust host certificates
/// from the host CA for the configured names.
async fn ssh_known_hosts(State(s): State<AppState>) -> Response {
    let Some(ca) = s.ssh.host.as_ref() else {
        return (StatusCode::NOT_FOUND, "The SSH host CA is not set up on this server (notario-server ssh init).\n")
            .into_response();
    };
    let patterns = s.cfg.ssh.known_hosts_patterns(&s.cfg.acme.allowed_suffixes).join(",");
    let line = ca.public_line(&format!("notario-ssh-host-ca@{}", s.cfg.hostname));
    file("text/plain; charset=utf-8", "ssh_known_hosts", format!("@cert-authority {patterns} {line}\n"))
}

async fn linux_sh(State(s): State<AppState>) -> Response {
    let v = DocVars::new(&s);
    match (LinuxSh { v: &v }).render() {
        Ok(body) => file("text/x-shellscript; charset=utf-8", "linux.sh", body),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn windows_ps1(State(s): State<AppState>) -> Response {
    let v = DocVars::new(&s);
    match (WindowsPs1 { v: &v }).render() {
        // CRLF line endings keep Windows PowerShell 5.1 happy when saved to disk.
        Ok(body) => file("text/plain; charset=utf-8", "windows.ps1", body.replace("\r\n", "\n").replace('\n', "\r\n")),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

#[derive(Template)]
#[template(path = "web/install.html")]
struct InstallPage<'a> {
    ctx: Ctx,
    v: &'a DocVars,
    root_expires: String,
    downloads: Vec<String>,
}

async fn install_page(State(s): State<AppState>, headers: HeaderMap) -> Response {
    let v = DocVars::new(&s);
    let root_expires = notario_core::inspect::parse_der(&s.root_der)
        .map(|i| crate::db::fmt_date(i.not_after.unix_timestamp()))
        .unwrap_or_default();
    let ctx = Ctx::maybe_user(&s, &headers, "install").await;
    render(InstallPage { ctx, v: &v, root_expires, downloads: list_downloads(&s) })
}

#[derive(Template)]
#[template(path = "web/docs.html")]
struct DocsPage<'a> {
    ctx: Ctx,
    title: String,
    body: String,
    topics: &'a [(&'a str, &'a str)],
    current: String,
}

/// Strip YAML front matter and render Markdown to HTML.
pub fn markdown_to_html(md: &str) -> String {
    let md = if let Some(rest) = md.strip_prefix("---\n") {
        rest.split_once("\n---\n").map(|(_, body)| body).unwrap_or(md)
    } else {
        md
    };
    let mut opts = pulldown_cmark::Options::empty();
    opts.insert(pulldown_cmark::Options::ENABLE_TABLES);
    opts.insert(pulldown_cmark::Options::ENABLE_STRIKETHROUGH);
    let parser = pulldown_cmark::Parser::new_ext(md, opts);
    let mut html = String::new();
    pulldown_cmark::html::push_html(&mut html, parser);
    // Links between reference files become links between docs pages.
    html.replace("<code>references/", "<code>").replace(".md</code>", "</code>")
}

async fn docs_page(State(s): State<AppState>, Path(topic): Path<String>, headers: HeaderMap) -> Response {
    let v = DocVars::new(&s);
    let Some(md) = doc_markdown(&topic, &v) else {
        return (StatusCode::NOT_FOUND, "no such topic").into_response();
    };
    let title = TOPICS.iter().find(|(slug, _)| *slug == topic).map(|t| t.1).unwrap_or("Docs").to_string();
    let ctx = Ctx::maybe_user(&s, &headers, "docs").await;
    render(DocsPage { ctx, title, body: markdown_to_html(&md), topics: TOPICS, current: topic })
}

pub fn build_skill_zip(v: &DocVars) -> anyhow::Result<Vec<u8>> {
    use zip::write::SimpleFileOptions;
    let mut buf = std::io::Cursor::new(Vec::new());
    {
        let mut z = zip::ZipWriter::new(&mut buf);
        let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        let files: Vec<(&str, String, u32)> = vec![
            ("notario/SKILL.md", SkillMd { v }.render()?, 0o644),
            ("notario/references/trust.md", TrustMd { v }.render()?, 0o644),
            ("notario/references/api.md", ApiMd { v }.render()?, 0o644),
            ("notario/references/acme.md", AcmeMd { v }.render()?, 0o644),
            ("notario/references/services.md", ServicesMd { v }.render()?, 0o644),
            ("notario/references/code-signing.md", CodeSigningMd { v }.render()?, 0o644),
            ("notario/references/ssh.md", SshMd { v }.render()?, 0o644),
            ("notario/scripts/issue-cert.sh", IssueSh { v }.render()?, 0o755),
            ("notario/scripts/issue-cert.ps1", IssuePs1 { v }.render()?, 0o644),
        ];
        for (name, content, mode) in files {
            z.start_file(name, opts.unix_permissions(mode))?;
            z.write_all(content.as_bytes())?;
        }
        z.finish()?;
    }
    Ok(buf.into_inner())
}

async fn skill_zip(State(s): State<AppState>) -> Response {
    let v = DocVars::new(&s);
    match build_skill_zip(&v) {
        Ok(bytes) => (
            [
                (header::CONTENT_TYPE, "application/zip"),
                (header::CONTENT_DISPOSITION, "attachment; filename=\"notario.zip\""),
            ],
            bytes,
        )
            .into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

pub fn list_downloads(s: &AppState) -> Vec<String> {
    let Some(dir) = &s.cfg.downloads_dir else { return vec![] };
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter(|e| e.file_type().map(|t| t.is_file()).unwrap_or(false))
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| !n.starts_with('.'))
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

async fn download(State(s): State<AppState>, Path(name): Path<String>) -> Response {
    if !list_downloads(&s).contains(&name) {
        return (StatusCode::NOT_FOUND, "no such file").into_response();
    }
    let path = s.cfg.downloads_dir.as_ref().unwrap().join(&name);
    match tokio::fs::read(&path).await {
        Ok(bytes) => (
            [
                (header::CONTENT_TYPE, "application/octet-stream".to_string()),
                (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\"")),
            ],
            bytes,
        )
            .into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "no such file").into_response(),
    }
}
