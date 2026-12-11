//! Prometheus metrics on a separate plain-HTTP listener (`[metrics]`).
//!
//! Counters live in a process-wide registry, so code that only has a database handle (the
//! audit log) or no state at all (ACME errors) can count. Gauges are read from the database
//! at scrape time, so they are never stale. The text exposition format is written by hand.

use crate::db;
use crate::state::AppState;
use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::{LazyLock, Mutex};

/// Distinct label sets kept per counter. Label values come from code constants, so this is
/// only a guard against a future bug turning user input into a label.
const MAX_SERIES: usize = 512;

/// Signing latency buckets (seconds). Software keys land in the first ones; a YubiKey takes
/// tens to hundreds of milliseconds.
const BUCKETS: [f64; 10] = [0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 5.0];

type Labels = Vec<(&'static str, String)>;

#[derive(Default)]
struct Histogram {
    buckets: [u64; BUCKETS.len()],
    count: u64,
    sum: f64,
}

#[derive(Default)]
struct Registry {
    counters: BTreeMap<&'static str, BTreeMap<Labels, u64>>,
    signing: BTreeMap<String, Histogram>,
}

static METRICS: LazyLock<Mutex<Registry>> = LazyLock::new(Default::default);

fn registry() -> std::sync::MutexGuard<'static, Registry> {
    METRICS.lock().unwrap_or_else(|p| p.into_inner())
}

/// Add one to a counter.
pub fn inc(name: &'static str, labels: &[(&'static str, &str)]) {
    inc_by(name, labels, 1);
}

/// Add `n` to a counter.
pub fn inc_by(name: &'static str, labels: &[(&'static str, &str)], n: u64) {
    let labels: Labels = labels.iter().map(|(k, v)| (*k, (*v).to_string())).collect();
    let mut r = registry();
    let series = r.counters.entry(name).or_default();
    if series.len() >= MAX_SERIES && !series.contains_key(&labels) {
        return;
    }
    *series.entry(labels).or_default() += n;
}

/// One SSH certificate signed (`kind` = user, host).
pub fn ssh_issued(kind: &str) {
    inc("notario_ssh_certificates_issued_total", &[("kind", kind)]);
}

/// Record one signing operation (`op` = leaf, crl).
pub fn observe_signing(op: &str, secs: f64, ok: bool) {
    let mut r = registry();
    let h = r.signing.entry(op.to_string()).or_default();
    h.count += 1;
    h.sum += secs;
    for (i, le) in BUCKETS.iter().enumerate() {
        if secs <= *le {
            h.buckets[i] += 1;
        }
    }
    if !ok {
        drop(r);
        inc("notario_signing_errors_total", &[("op", op)]);
    }
}

/// Coarse request area for `notario_http_requests_total`; never the raw path.
pub fn area(path: &str) -> &'static str {
    let first = path.trim_start_matches('/').split('/').next().unwrap_or("");
    match first {
        "api" => "api",
        "acme" => "acme",
        "" | "ca" | "crl" | "install" | "docs" | "skill" | "downloads" | "static" | "health" => "public",
        _ => "web",
    }
}

pub fn status_class(code: u16) -> &'static str {
    match code {
        200..=299 => "2xx",
        300..=399 => "3xx",
        400..=499 => "4xx",
        _ => "5xx",
    }
}

fn escape(v: &str) -> String {
    v.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

fn fmt_labels(labels: &[(&str, String)]) -> String {
    if labels.is_empty() {
        return String::new();
    }
    let inner: Vec<String> = labels.iter().map(|(k, v)| format!("{k}=\"{}\"", escape(v))).collect();
    format!("{{{}}}", inner.join(","))
}

/// Writes metric families in the text exposition format.
struct Out(String);

impl Out {
    fn family(&mut self, name: &str, kind: &str, help: &str) {
        let _ = writeln!(self.0, "# HELP {name} {help}\n# TYPE {name} {kind}");
    }
    fn sample(&mut self, name: &str, labels: &[(&str, String)], value: impl std::fmt::Display) {
        let _ = writeln!(self.0, "{name}{} {value}", fmt_labels(labels));
    }
    fn gauge(&mut self, name: &str, help: &str, labels: &[(&str, String)], value: impl std::fmt::Display) {
        self.family(name, "gauge", help);
        self.sample(name, labels, value);
    }
}

const COUNTER_HELP: &[(&str, &str)] = &[
    ("notario_http_requests_total", "HTTP responses by area (api, acme, web, public) and status class."),
    ("notario_audit_events_total", "Audit events recorded, by action and outcome."),
    (
        "notario_certificates_issued_total",
        "Certificates signed since start, by profile, source and kind (issue, renew).",
    ),
    ("notario_acme_errors_total", "ACME error responses by RFC 8555 error type."),
    ("notario_ssh_certificates_issued_total", "SSH certificates signed since start, by kind (user, host)."),
    (
        "notario_timestamps_total",
        "RFC 3161 timestamp requests answered, by outcome (granted, or the PKIFailureInfo name).",
    ),
    (
        "notario_ocsp_responses_total",
        "OCSP answers: one per certificate asked about (good, revoked, unknown), cached replies, or the error status.",
    ),
    ("notario_signatures_total", "Signing API requests by outcome (signed, pending, denied, refused, failed)."),
    ("notario_signing_errors_total", "Failed signing operations by operation (leaf, crl, ocsp, ...)."),
    ("notario_audit_forward_sent_total", "Audit events written to the SIEM connection ([audit.forward])."),
    ("notario_audit_forward_errors_total", "Audit forwarding failures by stage (connect, tls, write, db)."),
];

/// Counters and the signing histogram.
fn render_registry(out: &mut Out) {
    let r = registry();
    for (name, help) in COUNTER_HELP {
        out.family(name, "counter", help);
        if let Some(series) = r.counters.get(name) {
            for (labels, v) in series {
                out.sample(name, labels, v);
            }
        }
    }
    let name = "notario_signing_duration_seconds";
    out.family(name, "histogram", "Time to sign a certificate or CRL with the CA key (file or token).");
    for (op, h) in &r.signing {
        for (i, le) in BUCKETS.iter().enumerate() {
            out.sample(&format!("{name}_bucket"), &[("op", op.clone()), ("le", le.to_string())], h.buckets[i]);
        }
        out.sample(&format!("{name}_bucket"), &[("op", op.clone()), ("le", "+Inf".into())], h.count);
        out.sample(&format!("{name}_sum"), &[("op", op.clone())], h.sum);
        out.sample(&format!("{name}_count"), &[("op", op.clone())], h.count);
    }
}

/// The full scrape: build info, database gauges, then the counters.
pub async fn render(s: &AppState) -> anyhow::Result<String> {
    let mut out = Out(String::new());
    out.gauge(
        "notario_build_info",
        "Notario version and where the intermediate key lives.",
        &[("version", env!("CARGO_PKG_VERSION").into()), ("key_backend", s.ca.key().backend().into())],
        1,
    );

    let st = db::stats(&s.db).await?;
    let name = "notario_certificates";
    out.family(name, "gauge", "Issued certificates by state (the server's own excluded); expiring = within 30 days.");
    for (state, v) in
        [("active", st.active), ("expiring", st.expiring), ("expired", st.expired), ("revoked", st.revoked)]
    {
        out.sample(name, &[("state", state.into())], v);
    }

    let name = "notario_certificates_expiring";
    out.family(name, "gauge", "Active certificates expiring within N days (notify.expiry_days).");
    let mut days = s.cfg.notify.expiry_days.clone();
    days.sort_unstable();
    days.dedup();
    for d in &days {
        out.sample(name, &[("days", d.to_string())], db::count_expiring(&s.db, i64::from(*d)).await?);
    }
    let name = "notario_external_certificates_expiring";
    out.family(
        name,
        "gauge",
        "Certificates from other CAs, not muted, expiring within N days (expired ones included).",
    );
    for d in &days {
        out.sample(name, &[("days", d.to_string())], crate::external::count_expiring(&s.db, i64::from(*d)).await?);
    }

    if let Some((at, ok, _)) = crate::audit_chain::last_result(&s.db).await? {
        out.gauge(
            "notario_audit_chain_ok",
            "1 if the last audit log verification found the hash chain intact.",
            &[],
            i64::from(ok),
        );
        out.gauge(
            "notario_audit_chain_verified_timestamp_seconds",
            "When the audit log's hash chain was last verified.",
            &[],
            at,
        );
    }

    if let Some(crl) = db::get_crl(&s.db).await? {
        out.gauge("notario_crl_number", "Number of the current CRL.", &[], crl.crl_number);
        out.gauge(
            "notario_crl_this_update_timestamp_seconds",
            "thisUpdate of the current CRL (Unix time).",
            &[],
            crl.this_update,
        );
        out.gauge(
            "notario_crl_next_update_timestamp_seconds",
            "nextUpdate of the current CRL (Unix time). Clients reject the CRL after it.",
            &[],
            crl.next_update,
        );
    }

    if let Some(k) = db::get_krl(&s.db).await? {
        let revoked: usize = db::revoked_ssh_for_krl(&s.db).await?.iter().map(|(_, v)| v.len()).sum();
        out.gauge("notario_ssh_krl_revoked", "SSH certificates in the KRL (revoked, not expired yet).", &[], revoked);
        out.gauge("notario_ssh_krl_version", "Version of the current SSH KRL.", &[], k.version);
        out.gauge(
            "notario_ssh_krl_generated_timestamp_seconds",
            "When the current SSH KRL was made (Unix time).",
            &[],
            k.generated_at,
        );
    }

    let name = "notario_ca_not_after_timestamp_seconds";
    out.family(name, "gauge", "Expiry (Unix time) of the root, the intermediate and the server's own certificate.");
    if let Ok(root) = notario_core::inspect::parse_der(&s.root_der) {
        out.sample(name, &[("ca", "root".into())], root.not_after.unix_timestamp());
    }
    out.sample(name, &[("ca", "intermediate".into())], s.ca.info().not_after.unix_timestamp());
    if let Some(t) = db::newest_self_cert_not_after(&s.db).await? {
        out.sample(name, &[("ca", "server".into())], t);
    }

    let name = "notario_endpoints";
    out.family(name, "gauge", "Unmuted endpoints by the status of their last scan (pending = never scanned).");
    let (counts, last_scan) = db::endpoint_status_counts(&s.db).await?;
    for (status, n) in counts {
        out.sample(name, &[("status", status)], n);
    }
    if let Some(t) = last_scan {
        out.gauge(
            "notario_endpoint_last_scan_timestamp_seconds",
            "When an endpoint was last scanned (Unix time).",
            &[],
            t,
        );
    }

    if s.cfg.audit.forward.enabled {
        out.gauge(
            "notario_audit_forward_connected",
            "1 while the audit forwarder holds a connection to the SIEM.",
            &[],
            u8::from(crate::forward::connected()),
        );
        if let Some(c) = crate::forward::cursor(&s.db).await? {
            out.gauge(
                "notario_audit_forward_lag_events",
                "Audit events recorded but not yet sent to the SIEM.",
                &[],
                c.lag,
            );
        }
    }

    render_registry(&mut out);
    Ok(out.0)
}

#[derive(Clone)]
struct MetricsState {
    app: AppState,
    /// SHA-256 of the bearer token, when one is required.
    token_hash: Option<[u8; 32]>,
}

async fn handler(State(m): State<MetricsState>, headers: HeaderMap) -> Response {
    if let Some(want) = m.token_hash {
        let given = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(|t| <[u8; 32]>::from(Sha256::digest(t.trim().as_bytes())));
        if given != Some(want) {
            return (StatusCode::UNAUTHORIZED, [(header::WWW_AUTHENTICATE, "Bearer")], "unauthorized\n")
                .into_response();
        }
    }
    match render(&m.app).await {
        Ok(body) => ([(header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")], body).into_response(),
        Err(e) => {
            tracing::error!("metrics scrape failed: {e:#}");
            (StatusCode::INTERNAL_SERVER_ERROR, "metrics unavailable\n").into_response()
        }
    }
}

/// The token from NOTARIO_METRICS_TOKEN or `metrics.bearer_token_file`, if any.
pub fn read_token(cfg: &crate::config::MetricsConfig) -> anyhow::Result<Option<String>> {
    if let Ok(t) = std::env::var("NOTARIO_METRICS_TOKEN") {
        return Ok(Some(t.trim().to_string()).filter(|t| !t.is_empty()));
    }
    match &cfg.bearer_token_file {
        Some(f) => {
            let t = std::fs::read_to_string(f)
                .map_err(|e| anyhow::anyhow!("reading metrics.bearer_token_file {}: {e}", f.display()))?;
            let t = t.trim().to_string();
            anyhow::ensure!(!t.is_empty(), "metrics.bearer_token_file {} is empty", f.display());
            Ok(Some(t))
        }
        None => Ok(None),
    }
}

pub fn router(app: AppState, token: Option<String>) -> Router {
    let token_hash = token.map(|t| <[u8; 32]>::from(Sha256::digest(t.as_bytes())));
    Router::new().route("/metrics", get(handler)).with_state(MetricsState { app, token_hash })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn areas_and_classes() {
        assert_eq!(area("/api/v1/certificates"), "api");
        assert_eq!(area("/acme/new-order"), "acme");
        assert_eq!(area("/crl/intermediate.crl"), "public");
        assert_eq!(area("/"), "public");
        assert_eq!(area("/certs/new"), "web");
        assert_eq!(status_class(204), "2xx");
        assert_eq!(status_class(308), "3xx");
        assert_eq!(status_class(429), "4xx");
        assert_eq!(status_class(503), "5xx");
    }

    #[test]
    fn labels_are_escaped() {
        assert_eq!(fmt_labels(&[]), "");
        assert_eq!(fmt_labels(&[("a", "x\"y\\z\nw".into()), ("b", "1".into())]), r#"{a="x\"y\\z\nw",b="1"}"#);
    }

    #[test]
    fn counters_and_histogram_render() {
        inc("notario_acme_errors_total", &[("type", "badNonce")]);
        inc("notario_acme_errors_total", &[("type", "badNonce")]);
        observe_signing("unit-test", 0.003, true);
        observe_signing("unit-test", 2.0, false);
        let mut out = Out(String::new());
        render_registry(&mut out);
        let text = out.0;
        assert!(text.contains("# TYPE notario_acme_errors_total counter\n"));
        assert!(text.contains("notario_acme_errors_total{type=\"badNonce\"} 2\n"));
        assert!(text.contains("notario_signing_duration_seconds_bucket{op=\"unit-test\",le=\"0.001\"} 0\n"));
        assert!(text.contains("notario_signing_duration_seconds_bucket{op=\"unit-test\",le=\"0.005\"} 1\n"));
        assert!(text.contains("notario_signing_duration_seconds_bucket{op=\"unit-test\",le=\"5\"} 2\n"));
        assert!(text.contains("notario_signing_duration_seconds_bucket{op=\"unit-test\",le=\"+Inf\"} 2\n"));
        assert!(text.contains("notario_signing_duration_seconds_count{op=\"unit-test\"} 2\n"));
        assert!(text.contains("notario_signing_errors_total{op=\"unit-test\"} 1\n"));
        // Every sample line belongs to a family declared above it.
        for line in text.lines().filter(|l| !l.starts_with('#')) {
            let name = line.split(['{', ' ']).next().unwrap();
            let base = name.trim_end_matches("_bucket").trim_end_matches("_sum").trim_end_matches("_count");
            assert!(text.contains(&format!("# TYPE {base} ")) || text.contains(&format!("# TYPE {name} ")), "{line}");
        }
    }

    #[test]
    fn series_are_capped() {
        for i in 0..(MAX_SERIES + 50) {
            inc("notario_test_cap_total", &[("i", &i.to_string())]);
        }
        assert_eq!(registry().counters["notario_test_cap_total"].len(), MAX_SERIES);
    }
}
