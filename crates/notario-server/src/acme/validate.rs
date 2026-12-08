//! http-01 and dns-01 challenge validation.

use super::jws::b64e;
use crate::config::AcmeConfig;
use hickory_resolver::TokioResolver;
use hickory_resolver::config::{NameServerConfig, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use std::time::Duration;

pub struct Validator {
    http: reqwest::Client,
    resolver: Option<TokioResolver>,
    http01_port: u16,
}

impl Validator {
    pub fn new(cfg: &AcmeConfig) -> anyhow::Result<Self> {
        crate::tls::ensure_provider();
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::limited(10))
            // Like public CAs, follow redirects to HTTPS without checking the certificate.
            .danger_accept_invalid_certs(true)
            .user_agent("notario-acme-validator")
            .build()?;
        let resolver =
            build_resolver(&cfg.dns_resolvers).map_err(|e| tracing::warn!("dns-01 validation unavailable: {e}")).ok();
        Ok(Validator { http, resolver, http01_port: cfg.http01_port })
    }

    pub async fn http01(&self, id_type: &str, host: &str, token: &str, key_auth: &str) -> Result<(), String> {
        let host = if id_type == "ip" && host.contains(':') { format!("[{host}]") } else { host.to_string() };
        let port = if self.http01_port == 80 { String::new() } else { format!(":{}", self.http01_port) };
        let url = format!("http://{host}{port}/.well-known/acme-challenge/{token}");
        let resp = self.http.get(&url).send().await.map_err(|e| format!("fetching {url}: {}", error_chain(&e)))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(format!("{url} returned HTTP {status}"));
        }
        let body = resp.bytes().await.map_err(|e| format!("reading {url}: {e}"))?;
        let body = String::from_utf8_lossy(&body[..body.len().min(4096)]);
        if body.trim() == key_auth {
            Ok(())
        } else {
            Err(format!(
                "{url} returned '{}', expected the key authorization '{key_auth}'",
                body.trim().chars().take(120).collect::<String>()
            ))
        }
    }

    pub async fn dns01(&self, domain: &str, key_auth: &str) -> Result<(), String> {
        let resolver = self.resolver.as_ref().ok_or("no DNS resolver available for dns-01")?;
        let name = format!("_acme-challenge.{}.", domain.trim_end_matches('.'));
        let expected = b64e(&Sha256::digest(key_auth.as_bytes()));
        let lookup =
            resolver.txt_lookup(name.as_str()).await.map_err(|e| format!("TXT lookup for {name} failed: {e}"))?;
        let mut found = Vec::new();
        for record in lookup.answers() {
            if let hickory_resolver::proto::rr::RData::TXT(txt) = &record.data {
                let value: String = txt.txt_data.iter().map(|d| String::from_utf8_lossy(d).into_owned()).collect();
                if value == expected {
                    return Ok(());
                }
                found.push(value);
            }
        }
        Err(format!("no TXT record at {name} matches '{expected}' (found {found:?})"))
    }
}

/// Parse "10.0.0.1", "10.0.0.1:5353", "fd00::1" or "`[fd00::1]:5353`".
fn parse_server(s: &str) -> anyhow::Result<NameServerConfig> {
    let (ip, port) = match s.parse::<std::net::SocketAddr>() {
        Ok(sa) => (sa.ip(), sa.port()),
        Err(_) => (s.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>()?, 53),
    };
    let mut ns = NameServerConfig::udp_and_tcp(ip);
    for c in &mut ns.connections {
        c.port = port;
    }
    Ok(ns)
}

fn build_resolver(servers: &[String]) -> anyhow::Result<TokioResolver> {
    let mut builder = if servers.is_empty() {
        TokioResolver::builder_tokio()?
    } else {
        let ns = servers.iter().map(|s| parse_server(s)).collect::<anyhow::Result<Vec<_>>>()?;
        TokioResolver::builder_with_config(ResolverConfig::from_name_servers(ns), TokioRuntimeProvider::default())
    };
    // Always ask the server: challenge records change between attempts.
    builder.options_mut().cache_size = 0;
    Ok(builder.build()?)
}

fn error_chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut src = e.source();
    while let Some(inner) = src {
        s.push_str(": ");
        s.push_str(&inner.to_string());
        src = inner.source();
    }
    s
}
