//! Managed code-signing keys: the key is generated on the server (in a file sealed with
//! `master.key`, or on a PKCS#11 token) and never leaves it. Its code-signing certificate is an
//! ordinary row in `certificates`, marked not exportable, so `key.pem`, the PFX and the key in
//! the ZIP bundle are refused for it.
//!
//! The CLI (`notario-server signing-key`) and the web UI (`/signing`) both go through here.
//! Signing with the keys (`/api/v1/sign`, [`sign`]) signs a digest the client computed, at
//! once or after a second person approves it ([`decide`]).

use crate::audit::{self, Actor, Outcome};
use crate::authz::Principal;
use crate::config::{KeyBackend, KeyConfig};
use crate::db::{self, CertRow, NewSignRequest, NewSigningKey, SignRequestRow, SigningKeyRow};
use crate::error::{ServiceError, ServiceResult};
use crate::keystore;
use crate::signer::Origin;
use crate::state::AppState;
use anyhow::Context;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use notario_core::{CaKey, DigestAlg, KeyAlgorithm, LeafRequest, Profile, PublicKeyData, Subject, keys};
use serde_json::{Value, json};

/// Revocation reason used when a key is retired.
const RETIRE_REASON: &str = "cessationOfOperation";
/// Signatures made at once (each opens the key in a blocking task).
pub const MAX_CONCURRENT: usize = 8;
/// A request that needs approval waits this long.
pub const REQUEST_TTL: i64 = 3600;
/// Pending requests per key; more are refused until some are decided or expire.
pub const MAX_PENDING_PER_KEY: i64 = 50;
/// Finished requests are deleted after this (the audit log keeps the record).
pub const KEEP_REQUESTS: i64 = 90 * 86400;
pub const MAX_FILE_NAME: usize = 260;
pub const MAX_REASON: usize = 500;

/// Where a new key is generated.
#[derive(Debug, Clone)]
pub enum Backend {
    /// PKCS#8 sealed with `master.key`, bound to the key's name, in `signing_keys.key_ref`.
    File,
    /// On a PKCS#11 token: module, token and PIN file (`key_label` is filled in from the name
    /// when it is empty).
    Token(KeyConfig),
}

/// What [`create`] needs.
#[derive(Debug, Clone)]
pub struct CreateParams {
    pub name: String,
    pub team_id: Option<i64>,
    pub common_name: String,
    pub organization: Option<String>,
    pub days: u32,
    pub key_type: KeyAlgorithm,
    pub backend: Backend,
    pub require_approval: bool,
}

/// Names are short slugs: they appear in URLs, CLI arguments, audit targets and token labels.
pub fn validate_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-');
    if ok {
        Ok(())
    } else {
        Err(format!(
            "invalid signing key name '{name}': use 1 to 64 lowercase letters, digits and dashes, not starting or ending with a dash"
        ))
    }
}

/// The audit target of a key.
pub fn target(name: &str) -> String {
    format!("signing-key:{name}")
}

/// Default label of a key generated on a token.
pub fn token_label(name: &str) -> String {
    format!("notario-sign-{name}")
}

/// Binds a sealed key to its row, so one key's blob can't be moved under another name.
fn aad(name: &str) -> Vec<u8> {
    format!("notario:signing-key:{name}").into_bytes()
}

fn internal(e: impl Into<anyhow::Error>) -> ServiceError {
    ServiceError::Internal(e.into())
}

/// Generate a key, issue its code-signing certificate and record it.
pub async fn create(s: &AppState, p: CreateParams, origin: Origin<'_>) -> ServiceResult<SigningKeyRow> {
    validate_name(&p.name).map_err(ServiceError::bad)?;
    if db::signing_key_by_name(&s.db, &p.name).await?.is_some() {
        return Err(ServiceError::bad(format!("a signing key named '{}' already exists", p.name)));
    }
    if p.common_name.trim().is_empty() {
        return Err(ServiceError::bad("the certificate needs a common name"));
    }
    let team = match p.team_id {
        Some(id) => Some(db::get_team(&s.db, id).await?.ok_or_else(|| ServiceError::not_found("no such team"))?),
        None => None,
    };

    // Generate the key off the async workers: RSA and tokens are slow.
    let name = p.name.clone();
    let alg = p.key_type;
    let backend = p.backend.clone();
    let vault_key = s.clone();
    let (key, key_ref, backend_name) =
        tokio::task::spawn_blocking(move || -> anyhow::Result<(CaKey, Vec<u8>, &str)> {
            match backend {
                Backend::File => {
                    let kp = alg.generate()?;
                    let sealed = vault_key.vault.seal_aad(kp.serialized_der(), &aad(&name))?;
                    Ok((CaKey::from(kp), sealed, "file"))
                }
                Backend::Token(mut k) => {
                    k.backend = KeyBackend::Pkcs11;
                    if k.key_label.as_deref().is_none_or(str::is_empty) {
                        k.key_label = Some(token_label(&name));
                    }
                    let key = keystore::generate_token_key(&k, "signing key", "signing key", alg)?;
                    Ok((key, serde_json::to_vec(&k)?, "pkcs11"))
                }
            }
        })
        .await
        .context("key generation task")
        .map_err(internal)?
        .map_err(internal)?;

    let req = LeafRequest {
        profile: Profile::CodeSigning,
        subject: Subject {
            common_name: p.common_name.trim().to_string(),
            organization: p.organization.clone().filter(|o| !o.trim().is_empty()),
            ..Default::default()
        },
        sans: vec![],
        days: p.days,
        client_auth: false,
    };
    let actor = origin.actor();
    let cert = s.issue_managed(&req, &key.subject_public_key_info(), origin).await?;
    let id = db::insert_signing_key(
        &s.db,
        NewSigningKey {
            name: &p.name,
            team_id: p.team_id,
            cert_serial: &cert.serial,
            backend: backend_name,
            key_ref: &key_ref,
            key_type: alg.as_str(),
            require_approval: p.require_approval,
            created_by: &actor.who,
        },
    )
    .await?;
    audit::record(
        &s.db,
        &actor,
        "signing_key.create",
        Some(&target(&p.name)),
        Outcome::Ok,
        json!({
            "team": team.as_ref().map(|t| &t.name),
            "backend": backend_name,
            "key_type": alg.as_str(),
            "certificate": cert.serial,
            "require_approval": p.require_approval,
        }),
    )
    .await;
    tracing::info!(id, name = %p.name, backend = backend_name, "signing key created");
    get(s, &p.name).await
}

pub async fn get(s: &AppState, name: &str) -> ServiceResult<SigningKeyRow> {
    db::signing_key_by_name(&s.db, name)
        .await?
        .ok_or_else(|| ServiceError::not_found(format!("no signing key named '{name}'")))
}

/// The key's current certificate.
pub async fn certificate(s: &AppState, k: &SigningKeyRow) -> ServiceResult<CertRow> {
    s.get_cert(&k.cert_serial).await
}

/// Turn the approval requirement on or off.
pub async fn set_approval(s: &AppState, name: &str, on: bool, actor: &Actor) -> ServiceResult<SigningKeyRow> {
    let k = get(s, name).await?;
    if k.retired_at.is_some() {
        return Err(ServiceError::bad("this signing key is retired"));
    }
    if k.require_approval != on {
        db::set_signing_key_approval(&s.db, k.id, on).await?;
        audit::record(
            &s.db,
            actor,
            "signing_key.update",
            Some(&target(name)),
            Outcome::Ok,
            json!({ "require_approval": on }),
        )
        .await;
    }
    get(s, name).await
}

/// Stop using a key: it can no longer sign, and its certificate is revoked
/// (cessationOfOperation), so signatures made after this point don't validate. Signatures with
/// a timestamp from before the revocation keep validating.
pub async fn retire(s: &AppState, name: &str, actor: &Actor) -> ServiceResult<SigningKeyRow> {
    let k = get(s, name).await?;
    if k.retired_at.is_some() {
        return Err(ServiceError::bad("this signing key is already retired"));
    }
    db::retire_signing_key(&s.db, k.id).await?;
    let cancelled = db::cancel_sign_requests(&s.db, k.id, &actor.who, "the signing key was retired").await?;
    let cert = certificate(s, &k).await?;
    if cert.revoked_at.is_none() {
        s.revoke(&cert.serial, RETIRE_REASON, None, actor).await?;
    }
    audit::record(
        &s.db,
        actor,
        "signing_key.retire",
        Some(&target(name)),
        Outcome::Ok,
        json!({ "certificate": cert.serial, "backend": k.backend, "pending_cancelled": cancelled }),
    )
    .await;
    get(s, name).await
}

/// Open the key and check that it still matches its certificate. Blocking (a token may be
/// asked); call it from `spawn_blocking` on the server.
pub fn load_key(s: &AppState, k: &SigningKeyRow, cert: &CertRow) -> anyhow::Result<CaKey> {
    let key: CaKey = match k.backend.as_str() {
        "file" => {
            let der = s
                .vault
                .open_aad(&k.key_ref, &aad(&k.name))
                .with_context(|| format!("unsealing signing key '{}' (wrong master.key?)", k.name))?;
            keys::load_pkcs8_der(&der)?.into()
        }
        "pkcs11" => {
            let cfg: KeyConfig = serde_json::from_slice(&k.key_ref).context("reading the token settings")?;
            keystore::open_token_key(&cfg, &format!("signing key '{}'", k.name), "signing key")?
        }
        other => anyhow::bail!("signing key '{}' has an unknown backend '{other}'", k.name),
    };
    let spki = notario_core::inspect::spki_der(&cert.der())?;
    anyhow::ensure!(
        spki == key.subject_public_key_info(),
        "signing key '{}' does not match its certificate {}",
        k.name,
        cert.serial
    );
    Ok(key)
}

/// Check a token's signing keys when it is created: a global token with `sign` lists them,
/// and every listed key exists (and belongs to the team, for a team token).
pub async fn check_token_keys(
    s: &AppState,
    spec: &crate::scope::TokenSpec,
    team: Option<&db::Team>,
) -> Result<(), String> {
    spec.check_signing(team.is_some())?;
    for name in spec.signing_keys.iter().flatten() {
        let k = db::signing_key_by_name(&s.db, name)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("no signing key named '{name}'"))?;
        if let Some(t) = team
            && k.team_id != Some(t.id)
        {
            return Err(format!("signing key '{name}' does not belong to team {}", t.name));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- signing

/// Who asks for a signature.
pub struct Caller<'a> {
    pub principal: &'a Principal,
    pub actor: &'a Actor,
    /// The person behind the request: the user, or the user who made the token. They can't
    /// approve it. `None` for a token made on the server's command line.
    pub person: Option<&'a str>,
}

/// A digest to sign, as received.
pub struct SignInput {
    pub key: String,
    pub digest_alg: String,
    /// Base64 (standard or URL-safe alphabet, padding optional).
    pub digest: String,
    pub file_name: String,
    pub reason: String,
}

pub enum SignOutcome {
    /// Signed at once: the raw signature.
    Signed { signature: Vec<u8>, key: SigningKeyRow },
    /// Waiting for approval.
    Pending(SignRequestRow),
}

/// The person behind a token: its `created_by` is `web:<user>` or `cli:<user>`, or `cli`
/// for the server's command line.
pub fn token_person(created_by: Option<&str>) -> Option<String> {
    let c = created_by?;
    c.split_once(':').map(|(_, u)| u.to_string()).filter(|u| !u.is_empty())
}

fn clean_text(what: &str, raw: &str, max: usize, required: bool) -> ServiceResult<String> {
    let t = raw.trim();
    if required && t.is_empty() {
        return Err(ServiceError::bad(format!("{what} is required")));
    }
    if t.chars().count() > max {
        return Err(ServiceError::bad(format!("{what} is longer than {max} characters")));
    }
    if t.chars().any(char::is_control) {
        return Err(ServiceError::bad(format!("{what} contains control characters")));
    }
    Ok(t.to_string())
}

/// May this caller learn that the key exists? Administrators, members of its team, and
/// tokens allowed to sign with it.
fn sees_key(p: &Principal, k: &SigningKeyRow) -> bool {
    p.admin
        || p.may_sign(&k.name, k.team_id)
        || k.team_id.is_some_and(|t| p.grants.iter().any(|g| g.team.as_ref().is_some_and(|(id, _)| *id == t)))
}

/// Keys this caller may sign with, active ones only.
pub async fn usable_keys(s: &AppState, p: &Principal) -> ServiceResult<Vec<(SigningKeyRow, CertRow)>> {
    let mut out = Vec::new();
    for k in db::list_signing_keys(&s.db, None).await? {
        if k.retired_at.is_none() && p.may_sign(&k.name, k.team_id) {
            let c = certificate(s, &k).await?;
            out.push((k, c));
        }
    }
    Ok(out)
}

/// A key the caller may see (others look like they don't exist).
pub async fn visible_key(s: &AppState, p: &Principal, name: &str) -> ServiceResult<SigningKeyRow> {
    match db::signing_key_by_name(&s.db, name).await? {
        Some(k) if sees_key(p, &k) => Ok(k),
        _ => Err(ServiceError::not_found(format!("no signing key named '{name}'"))),
    }
}

async fn refused(s: &AppState, c: &Caller<'_>, key: &str, e: ServiceError) -> ServiceError {
    crate::metrics::inc("notario_signatures_total", &[("outcome", "refused")]);
    audit::record(
        &s.db,
        c.actor,
        "sign.request",
        Some(&target(key)),
        Outcome::Denied,
        json!({ "reason": e.to_string() }),
    )
    .await;
    e
}

type Checked = (SigningKeyRow, CertRow, DigestAlg, Vec<u8>, String, String);

async fn check_sign(s: &AppState, c: &Caller<'_>, key_name: &str, input: &SignInput) -> ServiceResult<Checked> {
    c.principal.require(crate::scope::Scope::Sign)?;
    let alg: DigestAlg = input.digest_alg.parse().map_err(|e: notario_core::Error| ServiceError::bad(e.to_string()))?;
    let digest = decode_digest(&input.digest, alg)?;
    let file_name = clean_text("file_name", &input.file_name, MAX_FILE_NAME, true)?;
    let reason = clean_text("reason", &input.reason, MAX_REASON, false)?;
    let k = visible_key(s, c.principal, key_name).await?;
    if !c.principal.may_sign(&k.name, k.team_id) {
        return Err(ServiceError::forbidden(format!("not allowed to sign with key '{}'", k.name)));
    }
    let cert = usable_cert(s, &k).await?;
    if !key_algs(&k).contains(&alg) {
        return Err(ServiceError::bad(format!(
            "key '{}' ({}) signs {} digests, not {}",
            k.name,
            k.key_type,
            key_algs(&k).iter().map(|a| a.as_str()).collect::<Vec<_>>().join(" or "),
            alg.as_str()
        )));
    }
    Ok((k, cert, alg, digest, file_name, reason))
}

/// Sign a digest, or queue it for approval.
pub async fn sign(s: &AppState, c: &Caller<'_>, input: SignInput) -> ServiceResult<SignOutcome> {
    let key_name = input.key.trim().to_string();
    let (k, cert, alg, digest, file_name, reason) = match check_sign(s, c, &key_name, &input).await {
        Ok(x) => x,
        Err(e) => return Err(refused(s, c, &key_name, e).await),
    };
    let mut detail = json!({
        "key": k.name,
        "digest_alg": alg.as_str(),
        "digest": hex::encode(&digest),
        "file_name": file_name,
        "reason": reason,
        "certificate": cert.serial,
    });
    let tgt = target(&k.name);

    if !k.require_approval {
        return match sign_now(s, &k, &cert, alg, &digest).await {
            Ok(signature) => {
                crate::metrics::inc("notario_signatures_total", &[("outcome", "signed")]);
                audit::record(&s.db, c.actor, "sign.issue", Some(&tgt), Outcome::Ok, detail).await;
                Ok(SignOutcome::Signed { signature, key: k })
            }
            Err(e) => {
                crate::metrics::inc("notario_signatures_total", &[("outcome", "failed")]);
                detail["error"] = json!(e.to_string());
                audit::record(&s.db, c.actor, "sign.issue", Some(&tgt), Outcome::Failed, detail).await;
                Err(e)
            }
        };
    }

    if db::count_pending_sign_requests(&s.db, k.id).await? >= MAX_PENDING_PER_KEY {
        let e = ServiceError::Unavailable(format!(
            "key '{}' already has {MAX_PENDING_PER_KEY} requests waiting for approval",
            k.name
        ));
        return Err(refused(s, c, &k.name, e).await);
    }
    let id = hex::encode(crate::crypto::random_bytes::<16>());
    db::insert_sign_request(
        &s.db,
        NewSignRequest {
            id: &id,
            key_id: k.id,
            digest_alg: alg.as_str(),
            digest: &digest,
            file_name: &file_name,
            reason: &reason,
            requested_by: &c.actor.who,
            requester: c.person,
            expires_at: db::now() + REQUEST_TTL,
        },
    )
    .await?;
    crate::metrics::inc("notario_signatures_total", &[("outcome", "pending")]);
    detail["request"] = json!(id);
    audit::record(&s.db, c.actor, "sign.request", Some(&tgt), Outcome::Ok, detail).await;
    Ok(SignOutcome::Pending(reload(s, &id).await?))
}

fn decode_digest(raw: &str, alg: DigestAlg) -> ServiceResult<Vec<u8>> {
    use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
    let raw = raw.trim();
    if raw.len() > 128 {
        return Err(ServiceError::bad("digest is too long"));
    }
    let unpadded = raw.trim_end_matches('=');
    let bytes = STANDARD_NO_PAD
        .decode(unpadded)
        .or_else(|_| URL_SAFE_NO_PAD.decode(unpadded))
        .map_err(|_| ServiceError::bad("digest is not base64"))?;
    if bytes.len() != alg.output_len() {
        return Err(ServiceError::bad(format!(
            "a {} digest is {} bytes, this one is {}",
            alg.as_str(),
            alg.output_len(),
            bytes.len()
        )));
    }
    Ok(bytes)
}

/// Digest algorithms a key signs, from its stored type (no need to open it). Matches
/// [`CaKey::digest_algs`].
pub fn key_algs(k: &SigningKeyRow) -> &'static [DigestAlg] {
    match k.key_type.as_str() {
        "ecdsa-p256" => &[DigestAlg::Sha256],
        "ecdsa-p384" => &[DigestAlg::Sha384],
        _ => &[DigestAlg::Sha256, DigestAlg::Sha384],
    }
}

/// The key's certificate, if a signature made now would be any use.
async fn usable_cert(s: &AppState, k: &SigningKeyRow) -> ServiceResult<CertRow> {
    if k.retired_at.is_some() {
        return Err(ServiceError::bad(format!("signing key '{}' is retired", k.name)));
    }
    let cert = certificate(s, k).await?;
    if cert.revoked_at.is_some() {
        return Err(ServiceError::bad(format!("the certificate of key '{}' is revoked", k.name)));
    }
    if cert.not_after <= db::now() {
        return Err(ServiceError::bad(format!(
            "the certificate of key '{}' expired on {}: renew it first",
            k.name,
            db::fmt_ts(cert.not_after)
        )));
    }
    Ok(cert)
}

async fn sign_now(
    s: &AppState,
    k: &SigningKeyRow,
    cert: &CertRow,
    alg: DigestAlg,
    digest: &[u8],
) -> ServiceResult<Vec<u8>> {
    let _slot = s.sign_slots.acquire().await.map_err(internal)?;
    let (st, k, cert, digest) = (s.clone(), k.clone(), cert.clone(), digest.to_vec());
    tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<u8>> {
        let key = load_key(&st, &k, &cert)?;
        Ok(key.sign_digest(alg, &digest)?)
    })
    .await
    .context("signing task")
    .map_err(internal)?
    .map_err(|e| {
        tracing::error!(error = %format!("{e:#}"), "code signature failed");
        crate::metrics::inc("notario_signing_errors_total", &[("operation", "code")]);
        internal(e)
    })
}

/// A request the caller may see: the one who asked, or someone who may approve it.
pub async fn request(s: &AppState, p: &Principal, actor: &Actor, id: &str) -> ServiceResult<SignRequestRow> {
    let not_found = || ServiceError::not_found(format!("no signing request {id}"));
    if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(not_found());
    }
    let r = db::sign_request(&s.db, &id.to_ascii_lowercase()).await?.ok_or_else(not_found)?;
    if r.requested_by == actor.who || p.may_approve(r.key_team_id) { Ok(r) } else { Err(not_found()) }
}

/// Approve (and sign) or deny a pending request. People only, never the requester.
pub async fn decide(
    s: &AppState,
    p: &Principal,
    actor: &Actor,
    id: &str,
    approve: bool,
    note: &str,
) -> ServiceResult<SignRequestRow> {
    let action = if approve { "sign.approve" } else { "sign.deny" };
    let r = request(s, p, actor, id).await?;
    let tgt = target(&r.key_name);
    let refusal = if !p.may_approve(r.key_team_id) {
        Some(ServiceError::forbidden(match r.key_team_id {
            Some(_) => "only an administrator or an admin of the key's team can decide signing requests",
            None => "only an administrator can decide requests for this key",
        }))
    } else if r.requested_by == actor.who || r.requester.as_deref() == Some(p.name.as_str()) {
        Some(ServiceError::forbidden("four-eyes rule: you can't decide your own signing request"))
    } else {
        None
    };
    if let Some(e) = refusal {
        let d = json!({ "request": r.id, "reason": e.to_string() });
        audit::record(&s.db, actor, action, Some(&tgt), Outcome::Denied, d).await;
        return Err(e);
    }
    let note = clean_text("note", note, MAX_REASON, false)?;
    let note = (!note.is_empty()).then_some(note);
    if r.effective_status() != "pending" {
        return Err(ServiceError::bad(format!("request {} is {}", r.id, r.effective_status())));
    }
    let taken = || ServiceError::bad(format!("request {} was decided by someone else or expired", r.id));
    let mut detail = json!({
        "request": r.id,
        "key": r.key_name,
        "digest_alg": r.digest_alg,
        "digest": hex::encode(&r.digest),
        "file_name": r.file_name,
        "requested_by": r.requested_by,
        "note": note,
    });
    if !approve {
        if !db::claim_sign_request(&s.db, &r.id, "denied", &actor.who, note.as_deref()).await? {
            return Err(taken());
        }
        crate::metrics::inc("notario_signatures_total", &[("outcome", "denied")]);
        audit::record(&s.db, actor, "sign.deny", Some(&tgt), Outcome::Ok, detail).await;
        return reload(s, &r.id).await;
    }

    let k = get(s, &r.key_name).await?;
    let cert = usable_cert(s, &k).await?;
    let alg: DigestAlg = r.digest_alg.parse().map_err(|e: notario_core::Error| internal(anyhow::anyhow!("{e}")))?;
    if !db::claim_sign_request(&s.db, &r.id, "signing", &actor.who, note.as_deref()).await? {
        return Err(taken());
    }
    audit::record(&s.db, actor, "sign.approve", Some(&tgt), Outcome::Ok, detail.clone()).await;
    // The signature is the requester's: `sign.issue` is recorded under their name.
    let requester = Actor::new(r.requested_by.clone(), None);
    detail["certificate"] = json!(cert.serial);
    detail["approved_by"] = json!(actor.who);
    match sign_now(s, &k, &cert, alg, &r.digest).await {
        Ok(sig) => {
            db::finish_sign_request(&s.db, &r.id, Some(&sig)).await?;
            crate::metrics::inc("notario_signatures_total", &[("outcome", "signed")]);
            audit::record(&s.db, &requester, "sign.issue", Some(&tgt), Outcome::Ok, detail).await;
        }
        Err(e) => {
            db::finish_sign_request(&s.db, &r.id, None).await?;
            crate::metrics::inc("notario_signatures_total", &[("outcome", "failed")]);
            detail["error"] = json!(e.to_string());
            audit::record(&s.db, &requester, "sign.issue", Some(&tgt), Outcome::Failed, detail).await;
            return Err(e);
        }
    }
    reload(s, &r.id).await
}

async fn reload(s: &AppState, id: &str) -> ServiceResult<SignRequestRow> {
    db::sign_request(&s.db, id).await?.ok_or_else(|| ServiceError::not_found(format!("no signing request {id}")))
}

/// Requests this person may decide, newest first: pending ones only, or recent ones of
/// every status. Tokens decide nothing and get an empty list.
pub async fn requests_for(
    s: &AppState,
    p: &Principal,
    key: Option<&SigningKeyRow>,
    pending: bool,
    limit: i64,
) -> ServiceResult<Vec<SignRequestRow>> {
    if p.kind != crate::authz::Kind::Web {
        return Ok(Vec::new());
    }
    let teams = (!p.admin).then(|| p.team_admin_of.clone());
    Ok(db::list_sign_requests(&s.db, key.map(|k| k.id), teams.as_deref(), pending, limit).await?)
}

/// JSON for a request; the signature only once signed.
pub fn request_json(r: &SignRequestRow) -> Value {
    json!({
        "id": r.id,
        "key": r.key_name,
        "status": r.effective_status(),
        "digest_alg": r.digest_alg,
        "digest": B64.encode(&r.digest),
        "file_name": r.file_name,
        "reason": r.reason,
        "requested_by": r.requested_by,
        "created_at": db::fmt_ts(r.created_at),
        "expires_at": db::fmt_ts(r.expires_at),
        "decided_by": r.decided_by,
        "decided_at": r.decided_at.map(db::fmt_ts),
        "note": r.note,
        "signature": r.signature.as_ref().filter(|_| r.status == "signed").map(|s| B64.encode(s)),
    })
}

/// Hourly housekeeping: expire old pending requests, delete old finished ones.
pub async fn sweep(s: &AppState) -> anyhow::Result<()> {
    let (expired, deleted) = db::sweep_sign_requests(&s.db, KEEP_REQUESTS).await?;
    if expired > 0 {
        crate::metrics::inc_by("notario_signatures_total", &[("outcome", "expired")], expired);
        tracing::info!(expired, "signing requests expired without a decision");
    }
    if deleted > 0 {
        tracing::debug!(deleted, "old signing requests deleted");
    }
    Ok(())
}

/// Where the key lives, for listings: `sealed file`, or the token and label.
pub fn describe(k: &SigningKeyRow) -> String {
    match k.backend.as_str() {
        "pkcs11" => match serde_json::from_slice::<KeyConfig>(&k.key_ref) {
            Ok(c) => format!(
                "PKCS#11, token '{}', key '{}'",
                c.token_label.unwrap_or_default(),
                c.key_label.unwrap_or_default()
            ),
            Err(_) => "PKCS#11".into(),
        },
        _ => "sealed in the database".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for ok in ["release", "battleguard-2027", "a", "x1"] {
            assert!(validate_name(ok).is_ok(), "{ok}");
        }
        for bad in ["", "-a", "a-", "Release", "a b", "a/b", "a_b", &"a".repeat(65)] {
            assert!(validate_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn token_person_and_digests() {
        assert_eq!(token_person(Some("web:alice")).as_deref(), Some("alice"));
        assert_eq!(token_person(Some("cli:bob")).as_deref(), Some("bob"));
        assert_eq!(token_person(Some("cli")), None);
        assert_eq!(token_person(None), None);
        let d = B64.encode([7u8; 32]);
        assert_eq!(decode_digest(&d, DigestAlg::Sha256).unwrap(), vec![7u8; 32]);
        assert_eq!(decode_digest(d.trim_end_matches('='), DigestAlg::Sha256).unwrap(), vec![7u8; 32]);
        assert!(decode_digest(&d, DigestAlg::Sha384).is_err());
        assert!(decode_digest("not base64!", DigestAlg::Sha256).is_err());
        assert!(decode_digest(&"A".repeat(200), DigestAlg::Sha256).is_err());
        assert!(clean_text("f", "a\u{7}b", 10, true).is_err());
        assert!(clean_text("f", "  ", 10, true).is_err());
        assert!(clean_text("f", &"x".repeat(11), 10, true).is_err());
        assert_eq!(clean_text("f", " setup.exe ", 10, true).unwrap(), "setup.exe");
    }

    #[test]
    fn sealed_keys_are_bound_to_their_name() {
        let vault = crate::crypto::KeyVault::new(&[7u8; 32]);
        let kp = KeyAlgorithm::EcdsaP256.generate().unwrap();
        let sealed = vault.seal_aad(kp.serialized_der(), &aad("release")).unwrap();
        assert_eq!(vault.open_aad(&sealed, &aad("release")).unwrap(), kp.serialized_der());
        assert!(vault.open_aad(&sealed, &aad("other")).is_err());
    }
}
