//! Managed code-signing keys: the key is generated on the server (in a file sealed with
//! `master.key`, or on a PKCS#11 token) and never leaves it. Its code-signing certificate is an
//! ordinary row in `certificates`, marked not exportable, so `key.pem`, the PFX and the key in
//! the ZIP bundle are refused for it.
//!
//! The CLI (`notario-server signing-key`) and the web UI (`/signing`) both go through here.
//! Signing with the keys (`/api/v1/sign`) comes in the next slice and uses [`load_key`].

use crate::audit::{self, Actor, Outcome};
use crate::config::{KeyBackend, KeyConfig};
use crate::db::{self, CertRow, NewSigningKey, SigningKeyRow};
use crate::error::{ServiceError, ServiceResult};
use crate::keystore;
use crate::signer::Origin;
use crate::state::AppState;
use anyhow::Context;
use notario_core::{CaKey, KeyAlgorithm, LeafRequest, Profile, PublicKeyData, Subject, keys};
use serde_json::json;

/// Revocation reason used when a key is retired.
const RETIRE_REASON: &str = "cessationOfOperation";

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
    let cert = certificate(s, &k).await?;
    if cert.revoked_at.is_none() {
        s.revoke(&cert.serial, RETIRE_REASON, actor).await?;
    }
    audit::record(
        &s.db,
        actor,
        "signing_key.retire",
        Some(&target(name)),
        Outcome::Ok,
        json!({ "certificate": cert.serial, "backend": k.backend }),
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
    fn sealed_keys_are_bound_to_their_name() {
        let vault = crate::crypto::KeyVault::new(&[7u8; 32]);
        let kp = KeyAlgorithm::EcdsaP256.generate().unwrap();
        let sealed = vault.seal_aad(kp.serialized_der(), &aad("release")).unwrap();
        assert_eq!(vault.open_aad(&sealed, &aad("release")).unwrap(), kp.serialized_der());
        assert!(vault.open_aad(&sealed, &aad("other")).is_err());
    }
}
