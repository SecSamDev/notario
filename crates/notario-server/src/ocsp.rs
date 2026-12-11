//! The OCSP responder over HTTP (RFC 6960, appendix A): `POST /ocsp` with a DER request, or
//! `GET /ocsp/{base64}`. The answer is always a DER `OCSPResponse`; only transport problems
//! (wrong content type, too large, no responder) are HTTP errors.
//!
//! Status comes from the certificate inventory: `good` for a certificate this intermediate
//! issued and that is not revoked, `revoked` with the time and reason, `unknown` for anything
//! else. Responses to requests without a nonce are the same for everyone, so they are cached by
//! request until half their validity has passed; a revocation clears the cache.

use crate::db;
use crate::state::AppState;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use notario_core::ocsp::{
    ErrorStatus, MAX_REQUEST, REQUEST_CONTENT_TYPE, RESPONSE_CONTENT_TYPE, Status, error_response, parse_request,
};
use std::collections::HashMap;
use std::sync::Mutex;

/// Most cached responses; past this the cache starts over.
const CACHE_MAX: usize = 10_000;

/// A cached response: its DER, and until when to hand it out.
type Cached = (Vec<u8>, i64);

/// Signed responses to requests without a nonce, by request DER.
#[derive(Default)]
pub struct Cache(Mutex<HashMap<Vec<u8>, Cached>>);

impl Cache {
    fn get(&self, req: &[u8]) -> Option<Vec<u8>> {
        let map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        map.get(req).filter(|(_, until)| db::now() < *until).map(|(der, _)| der.clone())
    }

    fn put(&self, req: Vec<u8>, resp: Vec<u8>, until: i64) {
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= CACHE_MAX {
            map.clear();
        }
        map.insert(req, (resp, until));
    }

    /// Forget every response: called on revocation.
    pub fn clear(&self) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

fn reply(der: Vec<u8>, max_age: Option<i64>) -> Response {
    let mut r = ([(header::CONTENT_TYPE, RESPONSE_CONTENT_TYPE)], der).into_response();
    // RFC 5019, section 6.2: caching proxies may keep GET responses until nextUpdate.
    let cc = match max_age {
        Some(s) if s > 0 => format!("max-age={s}, public, no-transform, must-revalidate"),
        _ => "no-store".into(),
    };
    if let Ok(v) = header::HeaderValue::from_str(&cc) {
        r.headers_mut().insert(header::CACHE_CONTROL, v);
    }
    r
}

fn error(status: ErrorStatus) -> Response {
    crate::metrics::inc("notario_ocsp_responses_total", &[("status", status.as_str())]);
    reply(error_response(status), None)
}

/// `POST /ocsp`.
pub async fn post(State(s): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let ct = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
    if !ct.split(';').next().unwrap_or("").trim().eq_ignore_ascii_case(REQUEST_CONTENT_TYPE) {
        return (StatusCode::UNSUPPORTED_MEDIA_TYPE, format!("send a DER OCSPRequest as {REQUEST_CONTENT_TYPE}\n"))
            .into_response();
    }
    answer(&s, body.to_vec()).await
}

/// `GET /ocsp/{base64}`: the request, base64 then URL-encoded (RFC 6960, appendix A.1). Some
/// clients send URL-safe base64 or leave the padding out, so both are accepted.
pub async fn get(State(s): State<AppState>, Path(encoded): Path<String>) -> Response {
    // Base64 of MAX_REQUEST bytes, with room for padding.
    if encoded.len() > MAX_REQUEST / 3 * 4 + 8 {
        return error_if_set_up(&s, ErrorStatus::MalformedRequest);
    }
    let trimmed = encoded.trim_end_matches('=');
    let der = base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed));
    match der {
        Ok(der) => answer(&s, der).await,
        Err(_) => error_if_set_up(&s, ErrorStatus::MalformedRequest),
    }
}

fn error_if_set_up(s: &AppState, status: ErrorStatus) -> Response {
    if s.ocsp.is_none() {
        return not_set_up();
    }
    error(status)
}

fn not_set_up() -> Response {
    (StatusCode::SERVICE_UNAVAILABLE, "the OCSP responder is not set up\n").into_response()
}

/// What a certificate's row says, for one CertID this responder answers for.
async fn lookup(s: &AppState, id: &notario_core::ocsp::CertId) -> Result<Status, crate::error::ServiceError> {
    let Some(serial) = id.serial_hex() else { return Ok(Status::Unknown) };
    let Some(row) = db::get_cert(&s.db, &serial).await? else { return Ok(Status::Unknown) };
    Ok(match row.revoked_at {
        None => Status::Good,
        Some(at) => Status::Revoked {
            at: db::ts(at),
            reason: row.revocation_reason.as_deref().and_then(notario_core::ocsp::reason_code),
        },
    })
}

async fn answer(s: &AppState, der: Vec<u8>) -> Response {
    let Some(responder) = &s.ocsp else { return not_set_up() };
    let req = match parse_request(&der) {
        Ok(r) => r,
        Err(r) => {
            tracing::debug!("OCSP request refused: {}", r.message);
            return error(r.status);
        }
    };
    let validity = s.cfg.ocsp.validity_hours as i64 * 3600;
    if !req.has_nonce()
        && let Some(cached) = s.ocsp_cache.get(&der)
    {
        crate::metrics::inc("notario_ocsp_responses_total", &[("status", "cached")]);
        return reply(cached, Some(validity / 2));
    }
    let mut statuses = Vec::with_capacity(req.certs.len());
    for id in &req.certs {
        let st = if responder.is_ours(id) {
            match lookup(s, id).await {
                Ok(st) => st,
                Err(e) => {
                    tracing::error!("OCSP status lookup failed: {e}");
                    return error(ErrorStatus::TryLater);
                }
            }
        } else {
            Status::Unknown
        };
        statuses.push(st);
    }
    // A token key can be slow; don't let a flood of requests queue up on it unbounded.
    let Ok(_slot) = s.ocsp_slots.acquire().await else { return error(ErrorStatus::TryLater) };
    let st = s.clone();
    let now = time::OffsetDateTime::now_utc();
    let statuses_for_sign = statuses.clone();
    let req_for_sign = req.clone();
    let signed = tokio::task::spawn_blocking(move || {
        let started = std::time::Instant::now();
        let r = st.ocsp.as_ref().expect("checked above").respond(
            &req_for_sign,
            &statuses_for_sign,
            now,
            time::Duration::seconds(validity),
        );
        crate::metrics::observe_signing("ocsp", started.elapsed().as_secs_f64(), r.is_ok());
        r
    })
    .await;
    let resp = match signed {
        Ok(Ok(der)) => der,
        Ok(Err(e)) => {
            tracing::error!("OCSP signing failed: {e}");
            return error(ErrorStatus::InternalError);
        }
        Err(e) => {
            tracing::error!("OCSP signing task failed: {e}");
            return error(ErrorStatus::InternalError);
        }
    };
    for st in &statuses {
        crate::metrics::inc("notario_ocsp_responses_total", &[("status", st.as_str())]);
    }
    if req.has_nonce() {
        return reply(resp, None);
    }
    s.ocsp_cache.put(der, resp.clone(), now.unix_timestamp() + validity / 2);
    reply(resp, Some(validity / 2))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_expires_and_clears() {
        let c = Cache::default();
        c.put(b"a".to_vec(), b"1".to_vec(), db::now() + 60);
        c.put(b"b".to_vec(), b"2".to_vec(), db::now() - 1);
        assert_eq!(c.get(b"a").as_deref(), Some(&b"1"[..]));
        assert_eq!(c.get(b"b"), None, "expired");
        c.clear();
        assert_eq!(c.get(b"a"), None);
    }
}
