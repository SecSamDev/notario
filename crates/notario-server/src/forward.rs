//! Audit forwarding (`[audit.forward]`): every row of `audit_events` goes to a SIEM as RFC 5424
//! syslog over TLS with octet counting (RFC 5425), or plain TCP for a local relay.
//!
//! The table is the outbox. `audit_forward.last_id` is the last id written to the receiver;
//! the forwarder sends what comes after it, so events written by CLI processes, during an
//! outage or while notario was stopped are sent too. Delivery is at least once: after a
//! reconnect the last batch may be sent again (`event.id` identifies duplicates). Syslog has
//! no acknowledgements, so a batch written just as the receiver dies can be lost; the database
//! stays the record and `audit forward-cursor --set` replays it.

use crate::audit::Event;
use crate::config::ForwardConfig;
use crate::db::{self, Db};
use crate::metrics;
use anyhow::{Context, Result, anyhow};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use serde_json::{Map, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Notify;

/// Rows sent per write.
const BATCH: i64 = 200;
/// Receivers commonly cap a message at 64 KiB (usiemd's default); stay under it.
const MAX_MSG: usize = 60 * 1024;
/// Longest `notario.target` / truncated `notario.detail` kept in an oversized event.
const MAX_FIELD: usize = 4096;
const IO_TIMEOUT: Duration = Duration::from_secs(10);
/// Picks up events written by other processes (CLI) that cannot wake this one.
const POLL: Duration = Duration::from_secs(5);
const MAX_BACKOFF: Duration = Duration::from_secs(30);

static WAKE: LazyLock<Notify> = LazyLock::new(Notify::new);
static CONNECTED: AtomicBool = AtomicBool::new(false);

/// A new audit event was recorded (called by `audit::record`; a no-op without a forwarder).
pub fn wake() {
    WAKE.notify_one();
}

/// Whether the forwarder currently holds a connection.
pub fn connected() -> bool {
    CONNECTED.load(Ordering::Relaxed)
}

// ---------------------------------------------------------------------------------------------
// Cursor

pub struct Cursor {
    pub last_id: i64,
    pub updated_at: i64,
    /// Events after `last_id`.
    pub lag: i64,
}

/// The cursor, or `None` before forwarding first ran.
pub async fn cursor(db: &Db) -> Result<Option<Cursor>> {
    let row: Option<(i64, i64, i64)> = sqlx::query_as(
        "SELECT f.last_id, f.updated_at, (SELECT COUNT(*) FROM audit_events e WHERE e.id > f.last_id)
         FROM audit_forward f WHERE f.id = 1",
    )
    .fetch_optional(db)
    .await?;
    Ok(row.map(|(last_id, updated_at, lag)| Cursor { last_id, updated_at, lag }))
}

/// First start: begin after the newest event, so enabling forwarding does not send the
/// whole history (`audit forward-cursor --set 0` does that on purpose).
async fn seed(db: &Db) -> Result<i64> {
    sqlx::query(
        "INSERT OR IGNORE INTO audit_forward (id, last_id, updated_at)
         VALUES (1, (SELECT COALESCE(MAX(id), 0) FROM audit_events), ?)",
    )
    .bind(db::now())
    .execute(db)
    .await?;
    Ok(sqlx::query_scalar("SELECT last_id FROM audit_forward WHERE id = 1").fetch_one(db).await?)
}

/// Set the cursor (CLI). Events after `last_id` are sent (again) by the running server.
pub async fn set_cursor(db: &Db, last_id: i64) -> Result<()> {
    sqlx::query(
        "INSERT INTO audit_forward (id, last_id, updated_at) VALUES (1, ?, ?)
         ON CONFLICT(id) DO UPDATE SET last_id = excluded.last_id, updated_at = excluded.updated_at",
    )
    .bind(last_id.max(0))
    .bind(db::now())
    .execute(db)
    .await?;
    Ok(())
}

/// Move the cursor from `from` to `to`, unless someone set it meanwhile (then theirs wins).
async fn advance(db: &Db, from: i64, to: i64) -> Result<()> {
    sqlx::query("UPDATE audit_forward SET last_id = ?, updated_at = ? WHERE id = 1 AND last_id = ?")
        .bind(to)
        .bind(db::now())
        .bind(from)
        .execute(db)
        .await?;
    Ok(())
}

async fn batch(db: &Db, after: i64) -> Result<Vec<Event>> {
    Ok(sqlx::query_as(
        "SELECT id, ts, actor, client_ip, action, target, outcome, detail, hash
         FROM audit_events WHERE id > ? ORDER BY id LIMIT ?",
    )
    .bind(after)
    .bind(BATCH)
    .fetch_all(db)
    .await?)
}

// ---------------------------------------------------------------------------------------------
// Message format

/// One octet-counted RFC 5424 frame: `LEN SP <PRI>1 TS HOST notario PID MSGID - JSON`.
pub fn format(e: &Event, hostname: &str, pid: u32) -> Vec<u8> {
    // Facility 13 (log audit); ok = info, denied = notice, failed = warning.
    let severity = match e.outcome.as_str() {
        "ok" => 6,
        "denied" => 5,
        _ => 4,
    };
    let pri = 13 * 8 + severity;
    let msg = format!(
        "<{pri}>1 {} {} notario {pid} {} - {}",
        rfc3339(e.ts),
        header_token(hostname, 255),
        header_token(&e.action, 32),
        body(e, hostname)
    );
    let mut out = format!("{} ", msg.len()).into_bytes();
    out.extend_from_slice(msg.as_bytes());
    out
}

fn rfc3339(t: i64) -> String {
    db::ts(t).format(&time::format_description::well_known::Rfc3339).unwrap_or_else(|_| "-".into())
}

/// A syslog header field: printable ASCII without spaces, at most `max` characters, `-` if empty.
fn header_token(s: &str, max: usize) -> String {
    let t: String = s.chars().filter(|c| ('!'..='~').contains(c)).take(max).collect();
    if t.is_empty() { "-".into() } else { t }
}

fn truncate(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// The user name behind an actor: `web:alice` → `alice`, `acme:lego#1` → `lego#1`.
fn user_name(actor: &str) -> &str {
    match actor.split_once(':') {
        Some(("web" | "token" | "acme", name)) if !name.is_empty() => name,
        _ => actor,
    }
}

/// Flat dotted ECS keys: SIEMs such as usiemd take top-level keys as fields and do not
/// flatten nested objects.
fn body(e: &Event, hostname: &str) -> String {
    let target = e.target.as_deref().map(|t| truncate(t, MAX_FIELD));
    let detail: Option<Value> =
        e.detail.as_deref().map(|d| serde_json::from_str(d).unwrap_or_else(|_| Value::String(d.to_string())));
    let mut m = Map::new();
    let mut put = |k: &str, v: Value| {
        m.insert(k.to_string(), v);
    };
    put("@timestamp", rfc3339(e.ts).into());
    put("event.id", e.id.to_string().into());
    put("event.dataset", "notario.audit".into());
    put("event.module", "notario".into());
    put("event.kind", "event".into());
    put("event.action", e.action.clone().into());
    put("event.outcome", if e.outcome == "ok" { "success" } else { "failure" }.into());
    put("notario.outcome", e.outcome.clone().into());
    put("notario.actor", e.actor.clone().into());
    put("user.name", user_name(&e.actor).into());
    if let Some(ip) = &e.client_ip {
        put("source.ip", ip.clone().into());
    }
    if let Some(t) = target {
        put("notario.target", t.into());
    }
    // The event's link in the hash chain: the SIEM's copy is what makes rewriting the
    // database's chain detectable.
    if let Some(h) = &e.hash {
        put("notario.hash", h.clone().into());
    }
    put("host.name", hostname.into());
    put("service.name", "notario".into());
    put("service.version", env!("CARGO_PKG_VERSION").into());
    put("message", format!("{} by {} on {}: {}", e.action, e.actor, target.unwrap_or("-"), e.outcome).into());
    if let Some(d) = &detail {
        m.insert("notario.detail".into(), d.clone());
    }
    let mut s = Value::Object(m.clone()).to_string();
    if s.len() > MAX_MSG {
        let text = detail.map(|d| d.to_string()).unwrap_or_default();
        m.insert("notario.detail".into(), truncate(&text, MAX_FIELD).into());
        m.insert("notario.detail_truncated".into(), true.into());
        m.insert("message".into(), truncate(&format!("{} by {}: {}", e.action, e.actor, e.outcome), MAX_FIELD).into());
        s = Value::Object(m).to_string();
    }
    s
}

// ---------------------------------------------------------------------------------------------
// Transport

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

type Conn = Box<dyn Stream>;

/// Where and how to connect; built once at start so a bad file fails `serve`.
pub struct Sender {
    host: String,
    port: u16,
    target: String,
    tls: Option<(tokio_rustls::TlsConnector, ServerName<'static>)>,
}

impl Sender {
    pub fn new(cfg: &ForwardConfig, root_der: &[u8]) -> Result<Self> {
        let (host, port) = cfg.host_port()?;
        let tls = if cfg.tls {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(CertificateDer::from(root_der.to_vec())).context("adding the notario root")?;
            if let Some(path) = &cfg.ca_file {
                let mut n = 0;
                for c in CertificateDer::pem_file_iter(path)
                    .map_err(|e| anyhow!("audit.forward.ca_file {}: {e:?}", path.display()))?
                {
                    let c = c.map_err(|e| anyhow!("audit.forward.ca_file {}: {e:?}", path.display()))?;
                    roots.add(c).with_context(|| format!("audit.forward.ca_file {}", path.display()))?;
                    n += 1;
                }
                anyhow::ensure!(n > 0, "audit.forward.ca_file {} has no certificates", path.display());
            }
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let builder = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .context("TLS protocol versions")?
                .with_root_certificates(roots);
            let config = match (&cfg.client_cert_file, &cfg.client_key_file) {
                (Some(cert), Some(key)) => {
                    let chain = CertificateDer::pem_file_iter(cert)
                        .and_then(|it| it.collect::<Result<Vec<_>, _>>())
                        .map_err(|e| anyhow!("audit.forward.client_cert_file {}: {e:?}", cert.display()))?;
                    anyhow::ensure!(
                        !chain.is_empty(),
                        "audit.forward.client_cert_file {} has no certificates",
                        cert.display()
                    );
                    let key = PrivateKeyDer::from_pem_file(key)
                        .map_err(|e| anyhow!("audit.forward.client_key_file {}: {e:?}", key.display()))?;
                    builder.with_client_auth_cert(chain, key).context("audit.forward client certificate")?
                }
                _ => builder.with_no_client_auth(),
            };
            let name = cfg.server_name.clone().unwrap_or_else(|| host.clone());
            let name = ServerName::try_from(name.clone())
                .map_err(|_| anyhow!("audit.forward: '{name}' is not a valid TLS server name"))?;
            Some((tokio_rustls::TlsConnector::from(Arc::new(config)), name))
        } else {
            None
        };
        Ok(Sender { host, port, target: cfg.target.clone(), tls })
    }

    fn is_loopback(&self) -> bool {
        self.host == "localhost" || self.host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
    }

    async fn connect(&self) -> Result<Conn, Failure> {
        let tcp = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect((self.host.as_str(), self.port)))
            .await
            .map_err(|_| Failure::new("connect", anyhow!("timed out")))?
            .map_err(|e| Failure::new("connect", e.into()))?;
        let _ = tcp.set_nodelay(true);
        let Some((connector, name)) = &self.tls else { return Ok(Box::new(tcp)) };
        let tls = tokio::time::timeout(IO_TIMEOUT, connector.connect(name.clone(), tcp))
            .await
            .map_err(|_| Failure::new("tls", anyhow!("handshake timed out")))?
            .map_err(|e| Failure::new("tls", e.into()))?;
        Ok(Box::new(tls))
    }
}

struct Failure {
    stage: &'static str,
    err: anyhow::Error,
}

impl Failure {
    fn new(stage: &'static str, err: anyhow::Error) -> Self {
        Failure { stage, err }
    }
}

/// The receiver closed the connection (syslog receivers never send anything, so any
/// readable data or EOF means the connection is no longer usable).
async fn closed(conn: &mut Conn) -> bool {
    let mut b = [0u8; 64];
    tokio::select! {
        biased;
        _ = conn.read(&mut b) => true,
        _ = std::future::ready(()) => false,
    }
}

/// Send the next batch; returns how many events were sent.
async fn step(db: &Db, s: &Sender, hostname: &str, pid: u32, conn: &mut Option<Conn>) -> Result<usize, Failure> {
    let db_err = |e: anyhow::Error| Failure::new("db", e);
    let last = seed(db).await.map_err(db_err)?;
    let rows = batch(db, last).await.map_err(db_err)?;
    let Some(newest) = rows.last().map(|r| r.id) else { return Ok(0) };
    if let Some(c) = conn.as_mut()
        && closed(c).await
    {
        *conn = None;
    }
    if conn.is_none() {
        *conn = Some(s.connect().await?);
        CONNECTED.store(true, Ordering::Relaxed);
    }
    let mut buf = Vec::new();
    for r in &rows {
        buf.extend(format(r, hostname, pid));
    }
    let c = conn.as_mut().expect("connected above");
    tokio::time::timeout(IO_TIMEOUT, async {
        c.write_all(&buf).await?;
        c.flush().await
    })
    .await
    .map_err(|_| Failure::new("write", anyhow!("timed out")))?
    .map_err(|e| Failure::new("write", e.into()))?;
    advance(db, last, newest).await.map_err(db_err)?;
    metrics::inc_by("notario_audit_forward_sent_total", &[], rows.len() as u64);
    Ok(rows.len())
}

/// Start the forwarder (from `serve`).
pub fn spawn(db: Db, sender: Sender, hostname: String) {
    if sender.tls.is_none() && !sender.is_loopback() {
        tracing::warn!(
            "audit.forward sends plain TCP to {}: audit events cross the network unencrypted; set tls = true",
            sender.target
        );
    }
    tracing::info!("forwarding the audit log to {}", sender.target);
    tokio::spawn(async move {
        let pid = std::process::id();
        let mut conn: Option<Conn> = None;
        let mut backoff = Duration::from_secs(1);
        let mut failing = false;
        loop {
            match step(&db, &sender, &hostname, pid, &mut conn).await {
                Ok(n) => {
                    if failing && n > 0 {
                        tracing::info!("audit forwarding to {} works again", sender.target);
                        failing = false;
                    }
                    backoff = Duration::from_secs(1);
                    if n == 0 {
                        tokio::select! {
                            _ = WAKE.notified() => {}
                            _ = tokio::time::sleep(POLL) => {}
                        }
                    }
                }
                Err(f) => {
                    conn = None;
                    CONNECTED.store(false, Ordering::Relaxed);
                    metrics::inc("notario_audit_forward_errors_total", &[("stage", f.stage)]);
                    if !failing {
                        tracing::warn!(
                            "audit forwarding to {} failed ({}): {:#}; retrying, nothing is lost",
                            sender.target,
                            f.stage,
                            f.err
                        );
                        failing = true;
                    }
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{Actor, Outcome, record};
    use serde_json::json;

    fn event(outcome: &str, actor: &str, detail: Option<String>) -> Event {
        Event {
            id: 42,
            ts: 1_764_692_419,
            actor: actor.into(),
            client_ip: Some("10.0.0.5".into()),
            action: "cert.issue".into(),
            target: Some("ABCD".into()),
            outcome: outcome.into(),
            detail,
            hash: Some("ab".repeat(32)),
        }
    }

    /// Split a frame into (header fields, JSON body), checking the octet count.
    fn parse(frame: &[u8]) -> (Vec<String>, Value) {
        let text = std::str::from_utf8(frame).unwrap();
        let (len, msg) = text.split_once(' ').unwrap();
        assert_eq!(len.parse::<usize>().unwrap(), msg.len(), "octet count is the byte length");
        let (head, body) = msg.split_once(" - ").unwrap();
        (head.split(' ').map(String::from).collect(), serde_json::from_str(body).unwrap())
    }

    #[test]
    fn frame_header_and_flat_body() {
        let e = event("ok", "web:alice", Some(r#"{"cn":"wiki.lan","profile":"tls-server"}"#.into()));
        let (h, b) = parse(&format(&e, "ca.lan", 7));
        assert_eq!(h, ["<110>1", "2025-12-02T16:20:19Z", "ca.lan", "notario", "7", "cert.issue"]);
        assert_eq!(b["event.id"], "42");
        assert_eq!(b["event.dataset"], "notario.audit");
        assert_eq!(b["event.action"], "cert.issue");
        assert_eq!(b["notario.hash"], "ab".repeat(32));
        assert_eq!(b["event.outcome"], "success");
        assert_eq!(b["user.name"], "alice");
        assert_eq!(b["notario.actor"], "web:alice");
        assert_eq!(b["source.ip"], "10.0.0.5");
        assert_eq!(b["notario.target"], "ABCD");
        assert_eq!(b["notario.detail"]["cn"], "wiki.lan");
        assert_eq!(b["@timestamp"], "2025-12-02T16:20:19Z");
        assert!(b.as_object().unwrap().keys().all(|k| k == "notario.detail" || !b[k].is_object()));
    }

    #[test]
    fn severity_per_outcome() {
        assert!(format(&event("denied", "token:ci", None), "h", 1).windows(7).any(|w| w == b"<109>1 "));
        assert!(format(&event("failed", "system", None), "h", 1).windows(7).any(|w| w == b"<108>1 "));
        let (_, b) = parse(&format(&event("denied", "token:ci", None), "h", 1));
        assert_eq!(b["event.outcome"], "failure");
        assert_eq!(b["user.name"], "ci");
        assert!(b.get("notario.detail").is_none());
    }

    #[test]
    fn hostile_strings_stay_in_their_fields() {
        let mut e = event("ok", "web:mallory", None);
        e.action = "x y\n<13>1 forged ñ".repeat(4);
        e.target = Some("évil\n- {\"event.action\":\"x\"}".into());
        let frame = format(&e, "ca lan\n", 1);
        assert!(!frame.contains(&b'\n'), "no raw newlines in a frame");
        let (h, b) = parse(&frame);
        assert_eq!(h[2], "calan");
        assert!(h[5].len() <= 32 && h[5].chars().all(|c| c.is_ascii_graphic()));
        assert_eq!(b["notario.target"], "évil\n- {\"event.action\":\"x\"}");
        assert_eq!(b["event.action"], e.action);
        assert_eq!(header_token("", 32), "-");
    }

    #[test]
    fn oversized_events_are_truncated() {
        let big = json!({ "sans": "a".repeat(200_000) }).to_string();
        let mut e = event("ok", "web:alice", Some(big));
        e.target = Some("ü".repeat(10_000));
        let frame = format(&e, "ca.lan", 1);
        assert!(frame.len() < MAX_MSG + 1024);
        let (_, b) = parse(&frame);
        assert_eq!(b["notario.detail_truncated"], true);
        assert!(b["notario.detail"].as_str().unwrap().len() <= MAX_FIELD);
        assert!(b["notario.target"].as_str().unwrap().len() <= MAX_FIELD);
    }

    #[test]
    fn user_names() {
        assert_eq!(user_name("web:alice"), "alice");
        assert_eq!(user_name("acme:lego#1"), "lego#1");
        assert_eq!(user_name("cli"), "cli");
        assert_eq!(user_name("web:"), "web:");
    }

    #[test]
    fn config_checks() {
        let mut c = ForwardConfig { enabled: true, target: "siem.lan:6514".into(), ..Default::default() };
        assert_eq!(c.host_port().unwrap(), ("siem.lan".into(), 6514));
        c.validate().unwrap();
        c.target = "[::1]:6514".into();
        assert_eq!(c.host_port().unwrap(), ("::1".into(), 6514));
        for bad in ["siem.lan", "siem.lan:0", ":6514", "siem.lan:x", "a b:1"] {
            c.target = bad.into();
            assert!(c.validate().is_err(), "{bad}");
        }
        c.target = "127.0.0.1:514".into();
        c.client_cert_file = Some("c.pem".into());
        assert!(c.validate().is_err(), "cert without key");
        c.client_cert_file = None;
        c.tls = false;
        c.ca_file = Some("ca.pem".into());
        assert!(c.validate().is_err(), "ca_file without tls");
    }

    #[tokio::test]
    async fn cursor_starts_after_history_and_advances() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        let db: Db = pool;
        record(&db, &Actor::cli(), "user.add", Some("old"), Outcome::Ok, Value::Null).await;
        assert!(cursor(&db).await.unwrap().is_none());
        let last = seed(&db).await.unwrap();
        assert!(batch(&db, last).await.unwrap().is_empty(), "history is not sent");
        record(&db, &Actor::cli(), "user.add", Some("new"), Outcome::Ok, Value::Null).await;
        let rows = batch(&db, last).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].target.as_deref(), Some("new"));
        assert_eq!(cursor(&db).await.unwrap().unwrap().lag, 1);
        advance(&db, last, rows[0].id).await.unwrap();
        assert_eq!(cursor(&db).await.unwrap().unwrap().lag, 0);
        // A concurrent --set wins over an in-flight advance.
        set_cursor(&db, 0).await.unwrap();
        advance(&db, rows[0].id, rows[0].id + 5).await.unwrap();
        let c = cursor(&db).await.unwrap().unwrap();
        assert_eq!((c.last_id, c.lag), (0, 2));
        assert_eq!(seed(&db).await.unwrap(), 0, "seeding keeps an existing cursor");
    }
}
