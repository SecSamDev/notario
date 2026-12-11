//! The audit log as a hash chain: each event's `hash` is SHA-256 over the previous event's
//! hash and the event's own fields, so changing, inserting or deleting a row breaks every hash
//! after it. Hourly checkpoints timestamp the head of the chain with Notario's own TSA and are
//! forwarded to the SIEM, which also receives every event's hash: someone who can write to the
//! database can recompute the chain, but not the copies outside it.
//!
//! Every write takes SQLite's write lock first (`BEGIN IMMEDIATE`), so the server and
//! `notario-server` commands running beside it never chain two events to the same parent.
//! Retention deletes from the front; `audit_chain` keeps the hash of the last deleted event
//! (the anchor) so what remains still verifies.

use crate::db::{Db, now};
use crate::state::AppState;
use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{FromRow, Sqlite, Transaction};

/// The anchor of a chain that starts at the very first event.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// Events hashed or verified per query.
const BATCH: i64 = 2000;

/// The fields an event's hash covers, in order.
#[derive(Debug, Clone, FromRow)]
pub struct Row {
    pub id: i64,
    pub ts: i64,
    pub actor: String,
    pub client_ip: Option<String>,
    pub action: String,
    pub target: Option<String>,
    pub outcome: String,
    pub detail: Option<String>,
    pub hash: Option<String>,
}

/// SHA-256 over the previous hash, a newline, and the event as a JSON array. `detail` is the
/// stored text, never re-serialised, so the hash doesn't depend on JSON formatting.
pub fn event_hash(prev: &str, r: &Row) -> String {
    let body = json!([r.id, r.ts, r.actor, r.client_ip, r.action, r.target, r.outcome, r.detail]).to_string();
    let mut h = Sha256::new();
    h.update(prev.as_bytes());
    h.update(b"\n");
    h.update(body.as_bytes());
    hex::encode(h.finalize())
}

/// What a checkpoint's timestamp is over.
pub fn checkpoint_digest(last_event_id: i64, head_hash: &str) -> [u8; 32] {
    Sha256::digest(format!("notario-audit-checkpoint\n{last_event_id}\n{head_hash}").as_bytes()).into()
}

async fn anchor(tx: &mut Transaction<'static, Sqlite>) -> Result<(i64, String)> {
    let a: Option<(i64, String)> =
        sqlx::query_as("SELECT anchor_id, anchor_hash FROM audit_chain WHERE id = 1").fetch_optional(&mut **tx).await?;
    Ok(a.unwrap_or((0, GENESIS.into())))
}

/// Hash every event that has none yet (written before 0.8, or by an older binary), in order.
async fn backfill_tx(tx: &mut Transaction<'static, Sqlite>) -> Result<u64> {
    let (anchor_id, anchor_hash) = anchor(tx).await?;
    let mut done = 0;
    loop {
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT id, ts, actor, client_ip, action, target, outcome, detail, hash FROM audit_events
             WHERE hash IS NULL AND id > ? ORDER BY id LIMIT ?",
        )
        .bind(anchor_id)
        .bind(BATCH)
        .fetch_all(&mut **tx)
        .await?;
        let Some(first) = rows.first() else { return Ok(done) };
        let mut prev: String = sqlx::query_scalar(
            "SELECT hash FROM audit_events WHERE id < ? AND id > ? AND hash IS NOT NULL ORDER BY id DESC LIMIT 1",
        )
        .bind(first.id)
        .bind(anchor_id)
        .fetch_optional(&mut **tx)
        .await?
        .unwrap_or_else(|| anchor_hash.clone());
        for r in &rows {
            let h = event_hash(&prev, r);
            sqlx::query("UPDATE audit_events SET hash = ? WHERE id = ?").bind(&h).bind(r.id).execute(&mut **tx).await?;
            prev = h;
            done += 1;
        }
    }
}

/// Hash what has no hash yet. Run at startup so the cost isn't paid by the first request.
pub async fn backfill(db: &Db) -> Result<u64> {
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    let n = backfill_tx(&mut tx).await?;
    tx.commit().await?;
    Ok(n)
}

/// The last event's id and hash, or the anchor.
async fn head_tx(tx: &mut Transaction<'static, Sqlite>) -> Result<(i64, String)> {
    let (anchor_id, anchor_hash) = anchor(tx).await?;
    let last: Option<(i64, Option<String>)> =
        sqlx::query_as("SELECT id, hash FROM audit_events ORDER BY id DESC LIMIT 1").fetch_optional(&mut **tx).await?;
    Ok(match last {
        Some((id, Some(h))) if id > anchor_id => (id, h),
        _ => (anchor_id, anchor_hash),
    })
}

/// Append an event to the chain. Returns its id.
#[allow(clippy::too_many_arguments)]
pub async fn insert(
    db: &Db,
    ts: i64,
    actor: &str,
    client_ip: Option<&str>,
    action: &str,
    target: Option<&str>,
    outcome: &str,
    detail: Option<&str>,
) -> Result<i64> {
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    backfill_tx(&mut tx).await?;
    let (head_id, head_hash) = head_tx(&mut tx).await?;
    // Never reuse an id, even when retention emptied the table: the chain runs on from the
    // anchor.
    let mut row = Row {
        id: head_id + 1,
        ts,
        actor: actor.into(),
        client_ip: client_ip.map(Into::into),
        action: action.into(),
        target: target.map(Into::into),
        outcome: outcome.into(),
        detail: detail.map(Into::into),
        hash: None,
    };
    let h = event_hash(&head_hash, &row);
    row.hash = Some(h);
    sqlx::query(
        "INSERT INTO audit_events (id, ts, actor, client_ip, action, target, outcome, detail, hash)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(row.id)
    .bind(row.ts)
    .bind(&row.actor)
    .bind(&row.client_ip)
    .bind(&row.action)
    .bind(&row.target)
    .bind(&row.outcome)
    .bind(&row.detail)
    .bind(&row.hash)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(row.id)
}

/// Delete the events before `cutoff` from the front of the log: the leading run of events
/// that are all older, so what remains is one unbroken chain (an event dated earlier in the
/// middle, from a skewed clock, waits until everything before it goes too). The anchor moves to
/// the last one deleted. Returns how many were deleted.
pub async fn purge_before(db: &Db, cutoff: i64) -> Result<u64> {
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    backfill_tx(&mut tx).await?;
    let first_kept: Option<i64> =
        sqlx::query_scalar("SELECT MIN(id) FROM audit_events WHERE ts >= ?").bind(cutoff).fetch_one(&mut *tx).await?;
    let last: Option<(i64, Option<String>)> = sqlx::query_as(
        "SELECT id, hash FROM audit_events WHERE id < COALESCE(?, 9223372036854775807) ORDER BY id DESC LIMIT 1",
    )
    .bind(first_kept)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((id, Some(hash))) = last else { return Ok(0) };
    let n = sqlx::query("DELETE FROM audit_events WHERE id <= ?").bind(id).execute(&mut *tx).await?.rows_affected();
    sqlx::query("UPDATE audit_chain SET anchor_id = ?, anchor_hash = ? WHERE id = 1")
        .bind(id)
        .bind(&hash)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(n)
}

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct Checkpoint {
    pub id: i64,
    pub created_at: i64,
    pub last_event_id: i64,
    pub head_hash: String,
    #[serde(skip)]
    pub tst: Option<Vec<u8>>,
}

/// Checkpoint the head of the chain: timestamp it with `tsa` when there is one, store it, and
/// record an `audit.checkpoint` event (which the forwarder sends to the SIEM). Does nothing
/// when no event came since the last checkpoint.
pub async fn checkpoint(s: &AppState) -> Result<Option<Checkpoint>> {
    backfill(&s.db).await?;
    let head: Option<(i64, String)> =
        sqlx::query_as("SELECT id, hash FROM audit_events WHERE hash IS NOT NULL ORDER BY id DESC LIMIT 1")
            .fetch_optional(&s.db)
            .await?;
    let Some((last_event_id, head_hash)) = head else { return Ok(None) };
    let prev: Option<i64> =
        sqlx::query_scalar("SELECT MAX(last_event_id) FROM audit_checkpoints").fetch_one(&s.db).await?;
    if prev.is_some_and(|p| p >= last_event_id) {
        return Ok(None);
    }
    let digest = checkpoint_digest(last_event_id, &head_hash);
    let tst = if s.tsa.is_some() {
        let st = s.clone();
        tokio::task::spawn_blocking(move || {
            let req = notario_core::tsa::request_for_sha256(&digest).ok()?;
            let (resp, outcome) = st.tsa.as_ref()?.respond(&req, time::OffsetDateTime::now_utc());
            matches!(outcome, notario_core::tsa::Outcome::Granted { .. }).then_some(resp)
        })
        .await
        .context("checkpoint timestamp task")?
    } else {
        None
    };
    let t = now();
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO audit_checkpoints (created_at, last_event_id, head_hash, tst) VALUES (?, ?, ?, ?) RETURNING id",
    )
    .bind(t)
    .bind(last_event_id)
    .bind(&head_hash)
    .bind(&tst)
    .fetch_one(&s.db)
    .await?;
    crate::audit::record(
        &s.db,
        &crate::audit::Actor::system(),
        "audit.checkpoint",
        Some("audit"),
        crate::audit::Outcome::Ok,
        json!({ "last_event_id": last_event_id, "head_hash": head_hash, "timestamped": tst.is_some() }),
    )
    .await;
    Ok(Some(Checkpoint { id, created_at: t, last_event_id, head_hash, tst }))
}

/// What [`verify`] found.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Report {
    /// Events whose hash was checked.
    pub checked: u64,
    pub anchor_id: i64,
    pub head_id: i64,
    pub head_hash: String,
    pub checkpoints: u64,
    /// Checkpoints with a timestamp that verified.
    pub timestamped: u64,
    /// Everything wrong, first break first. Empty means the log is intact.
    pub problems: Vec<String>,
}

impl Report {
    pub fn ok(&self) -> bool {
        self.problems.is_empty()
    }

    /// One line for the web page, the metrics and the audit log.
    pub fn summary(&self) -> String {
        match self.problems.first() {
            None => format!(
                "intact: {} events up to #{}, {} checkpoints ({} timestamped)",
                self.checked, self.head_id, self.checkpoints, self.timestamped
            ),
            Some(p) => format!(
                "BROKEN: {p}{}",
                if self.problems.len() > 1 {
                    format!(" (and {} more)", self.problems.len() - 1)
                } else {
                    String::new()
                }
            ),
        }
    }
}

/// Walk the chain from the anchor and check every checkpoint. `intermediate_der` checks the
/// checkpoints' timestamps. Hashes events that have none first.
pub async fn verify(db: &Db, intermediate_der: &[u8]) -> Result<Report> {
    backfill(db).await?;
    let (anchor_id, anchor_hash): (i64, String) =
        sqlx::query_as("SELECT anchor_id, anchor_hash FROM audit_chain WHERE id = 1").fetch_one(db).await?;
    let mut rep = Report { anchor_id, head_id: anchor_id, head_hash: anchor_hash.clone(), ..Default::default() };
    let mut prev = anchor_hash;
    let mut after = anchor_id;
    let mut hashes: std::collections::HashMap<i64, String> = std::collections::HashMap::new();
    let wanted: Vec<i64> = sqlx::query_scalar("SELECT last_event_id FROM audit_checkpoints WHERE last_event_id > ?")
        .bind(anchor_id)
        .fetch_all(db)
        .await?;
    loop {
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT id, ts, actor, client_ip, action, target, outcome, detail, hash FROM audit_events
             WHERE id > ? ORDER BY id LIMIT ?",
        )
        .bind(after)
        .bind(BATCH)
        .fetch_all(db)
        .await?;
        if rows.is_empty() {
            break;
        }
        for r in &rows {
            let expected = event_hash(&prev, r);
            if rep.problems.len() < 20 {
                // The first event kept may follow a gap left by retention before 0.8.
                if r.id != after + 1 && rep.checked > 0 {
                    rep.problems.push(format!("events #{} to #{} are missing", after + 1, r.id - 1));
                }
                if r.hash.as_deref() != Some(expected.as_str()) {
                    rep.problems.push(format!("event #{} ({}) does not match the chain", r.id, r.action));
                }
            }
            // Go on from the stored hash, so one changed row is reported once, not for every
            // row after it.
            prev = r.hash.clone().unwrap_or(expected);
            if wanted.contains(&r.id) {
                hashes.insert(r.id, prev.clone());
            }
            after = r.id;
            rep.checked += 1;
        }
    }
    rep.head_id = after;
    rep.head_hash = prev;

    let cps: Vec<Checkpoint> =
        sqlx::query_as("SELECT id, created_at, last_event_id, head_hash, tst FROM audit_checkpoints ORDER BY id")
            .fetch_all(db)
            .await?;
    for cp in &cps {
        rep.checkpoints += 1;
        if let Some(tst) = &cp.tst {
            match notario_core::tsa::verify_response(
                tst,
                &checkpoint_digest(cp.last_event_id, &cp.head_hash),
                intermediate_der,
            ) {
                Ok(_) => rep.timestamped += 1,
                Err(e) => rep.problems.push(format!("checkpoint {}: its timestamp does not verify ({e})", cp.id)),
            }
        }
        if cp.last_event_id <= anchor_id {
            continue; // that part of the log was deleted by retention
        }
        if cp.last_event_id > rep.head_id {
            rep.problems.push(format!(
                "checkpoint {} covers events up to #{}, but the log ends at #{}: events were deleted",
                cp.id, cp.last_event_id, rep.head_id
            ));
            continue;
        }
        match hashes.get(&cp.last_event_id) {
            Some(h) if *h == cp.head_hash => {}
            Some(_) => rep
                .problems
                .push(format!("checkpoint {}: event #{} is not the event it timestamped", cp.id, cp.last_event_id)),
            None => rep.problems.push(format!("checkpoint {}: event #{} is missing", cp.id, cp.last_event_id)),
        }
    }
    Ok(rep)
}

/// Keep the result of the last verification, for the Audit page and the metrics.
pub async fn store_result(db: &Db, rep: &Report) -> Result<()> {
    sqlx::query("UPDATE audit_chain SET verified_at = ?, verified_ok = ?, verified_detail = ? WHERE id = 1")
        .bind(now())
        .bind(rep.ok())
        .bind(rep.summary())
        .execute(db)
        .await?;
    Ok(())
}

/// The last verification: when, whether the log was intact, and the summary.
pub async fn last_result(db: &Db) -> Result<Option<(i64, bool, String)>> {
    let r: Option<(Option<i64>, Option<bool>, Option<String>)> =
        sqlx::query_as("SELECT verified_at, verified_ok, verified_detail FROM audit_chain WHERE id = 1")
            .fetch_optional(db)
            .await?;
    Ok(match r {
        Some((Some(t), Some(ok), Some(d))) => Some((t, ok, d)),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn db() -> Db {
        let db = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        db
    }

    async fn add(db: &Db, ts: i64, action: &str) -> i64 {
        insert(db, ts, "web:alice", Some("10.0.0.1"), action, Some("t"), "ok", Some(r#"{"a":1}"#)).await.unwrap()
    }

    fn int() -> Vec<u8> {
        vec![]
    }

    #[tokio::test]
    async fn a_chain_verifies_and_tampering_is_found() {
        let db = db().await;
        for i in 0..5 {
            add(&db, 1000 + i, "cert.issue").await;
        }
        let rep = verify(&db, &int()).await.unwrap();
        assert!(rep.ok(), "{:?}", rep.problems);
        assert_eq!((rep.checked, rep.head_id), (5, 5));

        sqlx::query("UPDATE audit_events SET actor = 'web:mallory' WHERE id = 3").execute(&db).await.unwrap();
        let rep = verify(&db, &int()).await.unwrap();
        assert_eq!(rep.problems, vec!["event #3 (cert.issue) does not match the chain"]);

        sqlx::query("UPDATE audit_events SET actor = 'web:alice' WHERE id = 3").execute(&db).await.unwrap();
        sqlx::query("DELETE FROM audit_events WHERE id = 2").execute(&db).await.unwrap();
        let rep = verify(&db, &int()).await.unwrap();
        assert!(rep.problems[0].contains("#2 to #2 are missing"), "{:?}", rep.problems);
        assert!(
            rep.problems.iter().any(|p| p.contains("event #3")),
            "the next event no longer chains: {:?}",
            rep.problems
        );
    }

    #[tokio::test]
    async fn rows_from_before_the_chain_are_backfilled() {
        let db = db().await;
        for i in 0..3 {
            sqlx::query("INSERT INTO audit_events (ts, actor, action, outcome) VALUES (?, 'cli', 'old.event', 'ok')")
                .bind(100 + i)
                .execute(&db)
                .await
                .unwrap();
        }
        let id = add(&db, 200, "cert.issue").await;
        assert_eq!(id, 4);
        let unhashed: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM audit_events WHERE hash IS NULL").fetch_one(&db).await.unwrap();
        assert_eq!(unhashed, 0);
        assert!(verify(&db, &int()).await.unwrap().ok());
    }

    #[tokio::test]
    async fn retention_moves_the_anchor() {
        let db = db().await;
        // Event 5 is dated long ago (a skewed clock): it must not take event 4 with it.
        for ts in [1000, 1001, 1002, 2000, 1, 2001] {
            add(&db, ts, "cert.issue").await;
        }
        assert_eq!(purge_before(&db, 1003).await.unwrap(), 3);
        let rep = verify(&db, &int()).await.unwrap();
        assert!(rep.ok(), "{:?}", rep.problems);
        assert_eq!((rep.anchor_id, rep.checked, rep.head_id), (3, 3, 6));
        // Even with everything deleted, ids go on from the anchor.
        assert_eq!(purge_before(&db, 9999).await.unwrap(), 3);
        assert_eq!(add(&db, 10_000, "cert.issue").await, 7);
        assert!(verify(&db, &int()).await.unwrap().ok());
    }

    #[tokio::test]
    async fn checkpoints_catch_a_rewritten_or_cut_tail() {
        let db = db().await;
        for i in 0..4 {
            add(&db, 1000 + i, "cert.issue").await;
        }
        let head: (i64, String) =
            sqlx::query_as("SELECT id, hash FROM audit_events ORDER BY id DESC LIMIT 1").fetch_one(&db).await.unwrap();
        sqlx::query("INSERT INTO audit_checkpoints (created_at, last_event_id, head_hash) VALUES (1, ?, ?)")
            .bind(head.0)
            .bind(&head.1)
            .execute(&db)
            .await
            .unwrap();
        assert!(verify(&db, &int()).await.unwrap().ok());
        // Someone rewrites event 4 and recomputes its hash: the chain is consistent, the
        // checkpoint is not.
        let mut r: Row = sqlx::query_as(
            "SELECT id, ts, actor, client_ip, action, target, outcome, detail, hash FROM audit_events WHERE id = 4",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        let prev: String =
            sqlx::query_scalar("SELECT hash FROM audit_events WHERE id = 3").fetch_one(&db).await.unwrap();
        r.actor = "web:mallory".into();
        sqlx::query("UPDATE audit_events SET actor = ?, hash = ? WHERE id = 4")
            .bind(&r.actor)
            .bind(event_hash(&prev, &r))
            .execute(&db)
            .await
            .unwrap();
        let rep = verify(&db, &int()).await.unwrap();
        assert_eq!(rep.problems, vec!["checkpoint 1: event #4 is not the event it timestamped"]);
        // Or cuts the tail off.
        sqlx::query("DELETE FROM audit_events WHERE id = 4").execute(&db).await.unwrap();
        let rep = verify(&db, &int()).await.unwrap();
        assert!(rep.problems[0].contains("events were deleted"), "{:?}", rep.problems);
    }
}
