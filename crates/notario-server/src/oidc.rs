//! OpenID Connect relying party for the web UI's single sign-on (web/sso.rs).
//!
//! Authorization code flow with PKCE (S256), `state` and `nonce`, and a browser-binding
//! cookie. Small on purpose: discovery, code exchange, id_token checks and userinfo, on the
//! crates notario already uses (ring for RS256, reqwest, serde_json).
//!
//! Everything the provider sends is untrusted input. Bodies and tokens are size-bounded; only
//! RS256 id_tokens are accepted (`none`, HMAC and other algorithms are refused, so a public
//! key can never be used as an HMAC secret); `iss`, `aud`/`azp`, `exp`, `iat` and `nonce` are
//! checked; the userinfo `sub` must match the id_token's.
//!
//! Discovery is lazy: nothing is fetched until the first SSO login, so notario starts (and
//! keeps issuing certificates, including the provider's own) while the provider is down.

use crate::config::OidcConfig;
use crate::crypto::{ct_eq, random_token, sha256_hex};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Largest response body read from the provider.
const MAX_BODY: usize = 256 * 1024;
/// Largest id_token accepted.
const MAX_TOKEN: usize = 16 * 1024;
/// How long a started login may take.
const PENDING_TTL: Duration = Duration::from_secs(600);
/// Logins in progress at once (each holds a few hundred bytes).
const MAX_PENDING: usize = 1024;
/// How long discovery and keys are reused.
const META_TTL: Duration = Duration::from_secs(3600);
/// Clock skew allowed on `exp` and `iat`.
const SKEW: i64 = 60;
/// Groups accepted from the provider, and their length.
const MAX_GROUPS: usize = 256;
const MAX_CLAIM: usize = 256;
const SCOPES: &str = "openid profile email groups";

/// Why a login did not complete.
#[derive(Debug)]
pub enum Error {
    /// The browser's request: expired, replayed or tampered with. Start again.
    Refused(String),
    /// The provider is unreachable or answered something unacceptable.
    Provider(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Refused(m) => write!(f, "{m}"),
            Error::Provider(m) => write!(f, "single sign-on provider: {m}"),
        }
    }
}

fn provider(m: impl Into<String>) -> Error {
    Error::Provider(m.into())
}

/// What the provider told us about the user, after every check passed.
#[derive(Debug, Clone)]
pub struct Identity {
    pub sub: String,
    pub username: Option<String>,
    pub groups: Vec<String>,
    /// Where to go after login (already checked to be a local path).
    pub next: String,
}

/// A login that has been started: send the browser to `url` and set the binding cookie.
pub struct Started {
    pub url: String,
    pub binding: String,
}

#[derive(Debug, Clone, Deserialize)]
struct Metadata {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    userinfo_endpoint: String,
    jwks_uri: String,
}

/// An RS256 verification key from the provider's JWKS.
#[derive(Debug, Clone)]
pub(crate) struct RsaKey {
    kid: String,
    n: Vec<u8>,
    e: Vec<u8>,
}

struct Cached {
    at: Instant,
    meta: Metadata,
    keys: Vec<RsaKey>,
}

struct Pending {
    binding_hash: String,
    nonce: String,
    verifier: String,
    next: String,
    at: Instant,
}

pub struct Provider {
    issuer: String,
    client_id: String,
    secret: String,
    redirect_url: String,
    http: reqwest::Client,
    cache: tokio::sync::Mutex<Option<Cached>>,
    pending: Mutex<HashMap<String, Pending>>,
}

impl Provider {
    /// Read the client secret and build the HTTP client. Trusts this CA's root (the provider's
    /// certificate usually comes from it) plus `ca_file` and the built-in roots.
    pub fn new(cfg: &OidcConfig, redirect_url: String, root_der: &[u8]) -> anyhow::Result<Self> {
        use anyhow::Context;
        let secret = match (std::env::var("NOTARIO_OIDC_CLIENT_SECRET"), &cfg.client_secret_file) {
            (Ok(s), _) => s,
            (_, Some(f)) => std::fs::read_to_string(f)
                .with_context(|| format!("reading oidc.client_secret_file {}", f.display()))?
                .trim_end_matches(['\r', '\n'])
                .to_string(),
            (_, None) => anyhow::bail!("oidc is enabled but has no client_secret_file (or NOTARIO_OIDC_CLIENT_SECRET)"),
        };
        anyhow::ensure!(!secret.is_empty(), "the OIDC client secret is empty");
        crate::tls::ensure_provider();
        let mut b = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .add_root_certificate(reqwest::Certificate::from_der(root_der)?);
        if let Some(f) = &cfg.ca_file {
            let pem = std::fs::read(f).with_context(|| format!("reading oidc.ca_file {}", f.display()))?;
            for c in reqwest::Certificate::from_pem_bundle(&pem)? {
                b = b.add_root_certificate(c);
            }
        }
        Ok(Self::with_client(cfg, redirect_url, secret, b.build()?))
    }

    fn with_client(cfg: &OidcConfig, redirect_url: String, secret: String, http: reqwest::Client) -> Self {
        Provider {
            issuer: cfg.issuer.clone(),
            client_id: cfg.client_id.clone(),
            secret,
            redirect_url,
            http,
            cache: tokio::sync::Mutex::new(None),
            pending: Mutex::new(HashMap::new()),
        }
    }

    pub fn redirect_url(&self) -> &str {
        &self.redirect_url
    }

    /// Start a login: remember state, nonce and PKCE verifier, and return the provider URL
    /// to send the browser to plus the value of the binding cookie.
    pub async fn start(&self, next: String) -> Result<Started, Error> {
        let meta = self.metadata(false).await?.0;
        let state = random_token(32);
        let nonce = random_token(32);
        let verifier = random_token(48);
        let binding = random_token(32);
        {
            let mut p = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            p.retain(|_, v| v.at.elapsed() < PENDING_TTL);
            if p.len() >= MAX_PENDING {
                return Err(Error::Refused("too many logins in progress; try again in a few minutes".into()));
            }
            p.insert(
                sha256_hex(state.as_bytes()),
                Pending {
                    binding_hash: sha256_hex(binding.as_bytes()),
                    nonce: nonce.clone(),
                    verifier: verifier.clone(),
                    next,
                    at: Instant::now(),
                },
            );
        }
        let mut url = url::Url::parse(&meta.authorization_endpoint)
            .map_err(|e| provider(format!("bad authorization_endpoint: {e}")))?;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.client_id)
            .append_pair("redirect_uri", &self.redirect_url)
            .append_pair("scope", SCOPES)
            .append_pair("state", &state)
            .append_pair("nonce", &nonce)
            .append_pair("code_challenge", &pkce_challenge(&verifier))
            .append_pair("code_challenge_method", "S256");
        Ok(Started { url: url.into(), binding })
    }

    /// Finish a login from the callback: check state and binding, exchange the code, verify
    /// the id_token and read userinfo.
    pub async fn finish(&self, state: &str, code: &str, binding: Option<&str>) -> Result<Identity, Error> {
        let stale = || Error::Refused("this login expired or was already used; start again".into());
        if state.len() > 256 || code.is_empty() || code.len() > 2048 {
            return Err(stale());
        }
        let p = {
            let mut map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            map.remove(&sha256_hex(state.as_bytes())).ok_or_else(stale)?
        };
        if p.at.elapsed() >= PENDING_TTL {
            return Err(stale());
        }
        // The browser that finishes the login must be the one that started it: otherwise an
        // attacker could log a victim into the attacker's account (login CSRF).
        match binding {
            Some(b) if ct_eq(&sha256_hex(b.as_bytes()), &p.binding_hash) => {}
            _ => return Err(Error::Refused("this login was started in another browser or tab; start again".into())),
        }

        let (meta, mut keys) = self.metadata(false).await?;
        let auth = format!("{}:{}", form_encode(&self.client_id), form_encode(&self.secret));
        let resp = self
            .http
            .post(&meta.token_endpoint)
            .header(
                reqwest::header::AUTHORIZATION,
                format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(auth)),
            )
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", self.redirect_url.as_str()),
                ("code_verifier", p.verifier.as_str()),
            ])
            .send()
            .await
            .map_err(|e| provider(format!("token endpoint unreachable: {e}")))?;
        let tok: TokenResponse = read_json(resp, "token endpoint").await?;
        if !tok.token_type.eq_ignore_ascii_case("bearer") {
            return Err(provider("token endpoint did not return a bearer token"));
        }
        let now = crate::db::now();
        let claims = match verify_id_token(&tok.id_token, &keys, &self.issuer, &self.client_id, &p.nonce, now) {
            Err(VerifyError::UnknownKey) => {
                // The provider may have rotated its keys: fetch them again, once.
                keys = self.metadata(true).await?.1;
                verify_id_token(&tok.id_token, &keys, &self.issuer, &self.client_id, &p.nonce, now)
            }
            r => r,
        }
        .map_err(|e| provider(format!("id_token rejected: {e}")))?;

        let resp = self
            .http
            .get(&meta.userinfo_endpoint)
            .bearer_auth(&tok.access_token)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|e| provider(format!("userinfo endpoint unreachable: {e}")))?;
        let info: Value = read_json(resp, "userinfo endpoint").await?;
        let identity = identity_from_userinfo(&info, &claims.sub, p.next)?;
        Ok(identity)
    }

    /// Discovery document and keys, cached for an hour. `refresh` forces a new fetch.
    async fn metadata(&self, refresh: bool) -> Result<(Metadata, Vec<RsaKey>), Error> {
        let mut cache = self.cache.lock().await;
        if let Some(c) = cache.as_ref()
            && !refresh
            && c.at.elapsed() < META_TTL
        {
            return Ok((c.meta.clone(), c.keys.clone()));
        }
        let url = format!("{}/.well-known/openid-configuration", self.issuer.trim_end_matches('/'));
        let resp = self.http.get(&url).send().await.map_err(|e| provider(format!("discovery unreachable: {e}")))?;
        let meta: Metadata = read_json(resp, "discovery").await?;
        if meta.issuer != self.issuer {
            return Err(provider(format!(
                "discovery says the issuer is {:?}, configured is {:?}",
                truncate(&meta.issuer),
                self.issuer
            )));
        }
        let secure = self.issuer.starts_with("https://");
        for (name, u) in [
            ("authorization_endpoint", &meta.authorization_endpoint),
            ("token_endpoint", &meta.token_endpoint),
            ("userinfo_endpoint", &meta.userinfo_endpoint),
            ("jwks_uri", &meta.jwks_uri),
        ] {
            let ok = url::Url::parse(u).is_ok_and(|u| u.scheme() == "https" || (!secure && u.scheme() == "http"));
            if !ok {
                return Err(provider(format!("discovery has an unusable {name}")));
            }
        }
        let resp =
            self.http.get(&meta.jwks_uri).send().await.map_err(|e| provider(format!("jwks unreachable: {e}")))?;
        let jwks: Value = read_json(resp, "jwks").await?;
        let keys = rsa_keys(&jwks);
        if keys.is_empty() {
            return Err(provider("the provider publishes no RS256 signing key"));
        }
        *cache = Some(Cached { at: Instant::now(), meta: meta.clone(), keys: keys.clone() });
        Ok((meta, keys))
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    id_token: String,
    token_type: String,
}

/// application/x-www-form-urlencoded, as RFC 6749 §2.3.1 wants for Basic client credentials.
fn form_encode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// RFC 7636: BASE64URL(SHA256(verifier)).
pub(crate) fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

fn truncate(s: &str) -> String {
    s.chars().take(100).collect()
}

/// Read a bounded JSON body. Error answers show the OAuth `error` code, never the body.
async fn read_json<T: DeserializeOwned>(mut resp: reqwest::Response, what: &str) -> Result<T, Error> {
    let status = resp.status();
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| provider(format!("{what}: {e}")))? {
        if body.len() + chunk.len() > MAX_BODY {
            return Err(provider(format!("{what}: answer larger than {MAX_BODY} bytes")));
        }
        body.extend_from_slice(&chunk);
    }
    if !status.is_success() {
        let code = serde_json::from_slice::<Value>(&body)
            .ok()
            .and_then(|v| {
                v.get("error")
                    .and_then(Value::as_str)
                    .map(|s| s.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').take(64).collect::<String>())
            })
            .unwrap_or_default();
        return Err(provider(format!("{what} answered {status} {code}").trim_end().to_string()));
    }
    serde_json::from_slice(&body).map_err(|e| provider(format!("{what}: unexpected answer: {e}")))
}

/// The RS256 signing keys of a JWKS document. Other keys are ignored.
pub(crate) fn rsa_keys(jwks: &Value) -> Vec<RsaKey> {
    let Some(keys) = jwks.get("keys").and_then(Value::as_array) else { return vec![] };
    keys.iter()
        .take(32)
        .filter_map(|k| {
            let s = |n: &str| k.get(n).and_then(Value::as_str);
            if s("kty") != Some("RSA") || s("use").is_some_and(|u| u != "sig") || s("alg").is_some_and(|a| a != "RS256")
            {
                return None;
            }
            let n = URL_SAFE_NO_PAD.decode(s("n")?).ok()?;
            let e = URL_SAFE_NO_PAD.decode(s("e")?).ok()?;
            // 2048 to 8192 bits, as ring's RSA_PKCS1_2048_8192_SHA256 accepts.
            if !(256..=1025).contains(&n.len()) || e.is_empty() || e.len() > 8 {
                return None;
            }
            Some(RsaKey { kid: s("kid").unwrap_or_default().chars().take(MAX_CLAIM).collect(), n, e })
        })
        .collect()
}

/// The checked claims of an id_token.
#[derive(Debug)]
pub(crate) struct Claims {
    pub sub: String,
}

#[derive(Debug, PartialEq)]
pub(crate) enum VerifyError {
    /// No key with that `kid`: the provider may have rotated keys.
    UnknownKey,
    Invalid(String),
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VerifyError::UnknownKey => write!(f, "signed with an unknown key"),
            VerifyError::Invalid(m) => write!(f, "{m}"),
        }
    }
}

fn invalid(m: impl Into<String>) -> VerifyError {
    VerifyError::Invalid(m.into())
}

fn b64_json(part: &str, what: &str) -> Result<serde_json::Map<String, Value>, VerifyError> {
    let raw = URL_SAFE_NO_PAD.decode(part).map_err(|_| invalid(format!("{what} is not base64url")))?;
    match serde_json::from_slice::<Value>(&raw) {
        Ok(Value::Object(m)) => Ok(m),
        _ => Err(invalid(format!("{what} is not a JSON object"))),
    }
}

/// Check an id_token (compact JWS) signed with RS256 by one of `keys`.
pub(crate) fn verify_id_token(
    token: &str,
    keys: &[RsaKey],
    issuer: &str,
    client_id: &str,
    nonce: &str,
    now: i64,
) -> Result<Claims, VerifyError> {
    if token.len() > MAX_TOKEN {
        return Err(invalid("too large"));
    }
    let parts: Vec<&str> = token.split('.').collect();
    let [h, p, sig] = parts[..] else { return Err(invalid("not a compact JWS")) };

    let header = b64_json(h, "header")?;
    if header.get("alg").and_then(Value::as_str) != Some("RS256") {
        return Err(invalid("algorithm is not RS256"));
    }
    if header.contains_key("crit") {
        return Err(invalid("critical header parameters are not supported"));
    }
    let key = match header.get("kid") {
        Some(Value::String(kid)) => keys.iter().find(|k| &k.kid == kid).ok_or(VerifyError::UnknownKey)?,
        Some(_) => return Err(invalid("kid is not a string")),
        None if keys.len() == 1 => &keys[0],
        None => return Err(VerifyError::UnknownKey),
    };
    let sig = URL_SAFE_NO_PAD.decode(sig).map_err(|_| invalid("signature is not base64url"))?;
    let signed = &token[..h.len() + 1 + p.len()];
    aws_lc_rs::signature::RsaPublicKeyComponents { n: &key.n, e: &key.e }
        .verify(&aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA256, signed.as_bytes(), &sig)
        .map_err(|_| invalid("bad signature"))?;

    let c = b64_json(p, "payload")?;
    let str_claim = |n: &str| c.get(n).and_then(Value::as_str);
    let num_claim = |n: &str| c.get(n).and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)));
    if str_claim("iss") != Some(issuer) {
        return Err(invalid("wrong issuer"));
    }
    let aud: Vec<&str> = match c.get("aud") {
        Some(Value::String(a)) => vec![a.as_str()],
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
        _ => return Err(invalid("no audience")),
    };
    if !aud.contains(&client_id) {
        return Err(invalid("not issued for this client"));
    }
    match str_claim("azp") {
        Some(azp) if azp != client_id => return Err(invalid("authorized party is another client")),
        None if aud.len() > 1 => return Err(invalid("several audiences and no authorized party")),
        _ => {}
    }
    match num_claim("exp") {
        Some(exp) if exp > now - SKEW => {}
        Some(_) => return Err(invalid("expired")),
        None => return Err(invalid("no expiry")),
    }
    match num_claim("iat") {
        Some(iat) if iat <= now + SKEW => {}
        Some(_) => return Err(invalid("issued in the future")),
        None => return Err(invalid("no issue time")),
    }
    match str_claim("nonce") {
        Some(n) if ct_eq(n, nonce) => {}
        _ => return Err(invalid("wrong nonce")),
    }
    match str_claim("sub") {
        Some(s) if !s.is_empty() && s.len() <= MAX_CLAIM => Ok(Claims { sub: s.to_string() }),
        _ => Err(invalid("no usable subject")),
    }
}

/// The identity from a userinfo answer, which must be about the id_token's subject.
pub(crate) fn identity_from_userinfo(info: &Value, sub: &str, next: String) -> Result<Identity, Error> {
    if info.get("sub").and_then(Value::as_str) != Some(sub) {
        return Err(provider("userinfo is about another subject"));
    }
    let short = |n: &str| {
        info.get(n).and_then(Value::as_str).filter(|s| !s.is_empty() && s.len() <= MAX_CLAIM).map(str::to_string)
    };
    let groups = match info.get("groups") {
        None | Some(Value::Null) => vec![],
        Some(Value::Array(a)) if a.len() <= MAX_GROUPS => a
            .iter()
            .filter_map(Value::as_str)
            .filter(|g| !g.is_empty() && g.len() <= MAX_CLAIM)
            .map(str::to_string)
            .collect(),
        Some(_) => return Err(provider("userinfo has an unusable groups claim")),
    };
    Ok(Identity { sub: sub.to_string(), username: short("preferred_username"), groups, next })
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::{KeyPair, RSA_PKCS1_SHA256, RsaKeyPair, RsaPublicKeyComponents};
    use serde_json::json;

    const ISS: &str = "https://auth.example.lan";
    const CID: &str = "notario";
    const NONCE: &str = "n-0S6_WzA2Mj";
    const NOW: i64 = 1_800_000_000;

    fn keypair() -> RsaKeyPair {
        RsaKeyPair::from_pkcs8(include_bytes!("testdata/oidc_test_rs256.pk8")).unwrap()
    }

    fn jwk(kid: &str) -> Value {
        let c: RsaPublicKeyComponents<Vec<u8>> = keypair().public_key().into();
        json!({ "kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid,
                "n": URL_SAFE_NO_PAD.encode(c.n), "e": URL_SAFE_NO_PAD.encode(c.e) })
    }

    fn keys() -> Vec<RsaKey> {
        rsa_keys(&json!({ "keys": [jwk("k1")] }))
    }

    fn claims() -> Value {
        json!({ "iss": ISS, "aud": [CID], "azp": CID, "sub": "u-123", "exp": NOW + 300, "iat": NOW - 5, "nonce": NONCE })
    }

    fn sign(header: &Value, payload: &Value) -> String {
        let input =
            format!("{}.{}", URL_SAFE_NO_PAD.encode(header.to_string()), URL_SAFE_NO_PAD.encode(payload.to_string()));
        let kp = keypair();
        let mut sig = vec![0; kp.public_modulus_len()];
        kp.sign(&RSA_PKCS1_SHA256, &aws_lc_rs::rand::SystemRandom::new(), input.as_bytes(), &mut sig).unwrap();
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig))
    }

    fn token(payload: &Value) -> String {
        sign(&json!({ "alg": "RS256", "kid": "k1", "typ": "JWT" }), payload)
    }

    fn check(t: &str) -> Result<Claims, VerifyError> {
        verify_id_token(t, &keys(), ISS, CID, NONCE, NOW)
    }

    fn with(k: &str, v: Value) -> Value {
        let mut c = claims();
        c[k] = v;
        c
    }

    fn without(k: &str) -> Value {
        let mut c = claims();
        c.as_object_mut().unwrap().remove(k);
        c
    }

    fn rejected(t: &str, why: &str) {
        match check(t) {
            Err(VerifyError::Invalid(m)) => assert!(m.contains(why), "expected '{why}', got '{m}'"),
            other => panic!("expected rejection '{why}', got {other:?}"),
        }
    }

    #[test]
    fn valid_token_passes() {
        assert_eq!(check(&token(&claims())).unwrap().sub, "u-123");
        // A single audience string without azp is fine too.
        assert!(check(&token(&without("azp"))).is_ok());
        assert!(check(&token(&with("aud", json!(CID)))).is_ok());
    }

    #[test]
    fn claims_are_checked() {
        rejected(&token(&with("iss", json!("https://evil.lan"))), "wrong issuer");
        rejected(&token(&with("iss", json!(format!("{ISS}/")))), "wrong issuer");
        rejected(&token(&with("aud", json!(["other"]))), "not issued for this client");
        rejected(&token(&without("aud")), "no audience");
        rejected(&token(&with("azp", json!("other"))), "authorized party");
        let mut multi = without("azp");
        multi["aud"] = json!([CID, "other"]);
        rejected(&token(&multi), "several audiences");
        rejected(&token(&with("exp", json!(NOW - SKEW - 1))), "expired");
        rejected(&token(&without("exp")), "no expiry");
        rejected(&token(&with("iat", json!(NOW + SKEW + 10))), "future");
        rejected(&token(&without("iat")), "no issue time");
        rejected(&token(&with("nonce", json!("other"))), "wrong nonce");
        rejected(&token(&without("nonce")), "wrong nonce");
        rejected(&token(&with("sub", json!(""))), "subject");
        rejected(&token(&with("sub", json!(42))), "subject");
    }

    #[test]
    fn algorithm_confusion_is_refused() {
        // alg none, unsigned.
        let none = format!(
            "{}.{}.",
            URL_SAFE_NO_PAD.encode(json!({ "alg": "none" }).to_string()),
            URL_SAFE_NO_PAD.encode(claims().to_string())
        );
        rejected(&none, "not RS256");
        // HS256 "signed" with the public modulus as the HMAC secret.
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(json!({ "alg": "HS256", "kid": "k1" }).to_string()),
            URL_SAFE_NO_PAD.encode(claims().to_string())
        );
        let k = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, &keys()[0].n);
        let hs = format!("{input}.{}", URL_SAFE_NO_PAD.encode(aws_lc_rs::hmac::sign(&k, input.as_bytes())));
        rejected(&hs, "not RS256");
        rejected(&sign(&json!({ "alg": "RS256", "kid": "k1", "crit": ["exp"] }), &claims()), "critical");
    }

    #[test]
    fn signature_and_key_are_checked() {
        let good = token(&claims());
        // Payload swapped for another (valid-looking) one: the signature no longer matches.
        let other = token(&with("sub", json!("admin")));
        let parts: Vec<&str> = good.split('.').collect();
        let forged = format!("{}.{}.{}", parts[0], other.split('.').nth(1).unwrap(), parts[2]);
        rejected(&forged, "bad signature");
        let mut sig = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
        sig[10] ^= 1;
        rejected(&format!("{}.{}.{}", parts[0], parts[1], URL_SAFE_NO_PAD.encode(sig)), "bad signature");
        // Unknown kid asks for a key refresh; no kid is fine only with a single key.
        let unknown = sign(&json!({ "alg": "RS256", "kid": "k9" }), &claims());
        assert_eq!(check(&unknown).unwrap_err(), VerifyError::UnknownKey);
        let no_kid = sign(&json!({ "alg": "RS256" }), &claims());
        assert!(check(&no_kid).is_ok());
        let two = rsa_keys(&json!({ "keys": [jwk("k1"), jwk("k2")] }));
        assert_eq!(verify_id_token(&no_kid, &two, ISS, CID, NONCE, NOW).unwrap_err(), VerifyError::UnknownKey);
        assert!(verify_id_token(&good, &[], ISS, CID, NONCE, NOW).is_err());
    }

    #[test]
    fn malformed_input_is_refused() {
        rejected("a.b", "compact JWS");
        rejected("a.b.c.d", "compact JWS");
        rejected("!!.e30.AA", "base64url");
        rejected(&format!("{}.e30.AA", URL_SAFE_NO_PAD.encode("[1]")), "JSON object");
        rejected(&"a".repeat(MAX_TOKEN + 1), "too large");
        let good = token(&claims());
        let padded = format!("{good}==");
        assert!(check(&padded).is_err());
    }

    #[test]
    fn jwks_keeps_only_rs256_signing_keys() {
        let mut enc = jwk("enc");
        enc["use"] = json!("enc");
        let mut es = jwk("es");
        es["alg"] = json!("ES256");
        let mut small = jwk("small");
        small["n"] = json!(URL_SAFE_NO_PAD.encode([0xffu8; 128]));
        let ec = json!({ "kty": "EC", "kid": "ec", "crv": "P-256", "x": "AA", "y": "AA" });
        let k = rsa_keys(&json!({ "keys": [enc, es, small, ec, jwk("ok")] }));
        assert_eq!(k.iter().map(|k| k.kid.as_str()).collect::<Vec<_>>(), ["ok"]);
        assert!(rsa_keys(&json!({ "nokeys": [] })).is_empty());
    }

    #[test]
    fn pkce_matches_rfc7636_appendix_b() {
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn userinfo_must_match_the_subject() {
        let info =
            json!({ "sub": "u-123", "preferred_username": "sam", "email": "s@x.lan", "groups": ["a", "", 7, "b"] });
        let id = identity_from_userinfo(&info, "u-123", "/".into()).unwrap();
        assert_eq!((id.username.as_deref(), id.groups), (Some("sam"), vec!["a".to_string(), "b".to_string()]));
        assert!(identity_from_userinfo(&info, "u-999", "/".into()).is_err());
        assert!(identity_from_userinfo(&json!({ "sub": "u-123", "groups": "admins" }), "u-123", "/".into()).is_err());
        let none = identity_from_userinfo(&json!({ "sub": "u-123" }), "u-123", "/".into()).unwrap();
        assert!(none.groups.is_empty() && none.username.is_none());
    }

    // ------------------------------------------------------------ against a fake provider

    struct Fake {
        issuer: String,
        /// Claims of the next id_token (nonce filled in from the authorization request).
        claims: std::sync::Arc<Mutex<Value>>,
        userinfo: std::sync::Arc<Mutex<Value>>,
        verifier_ok: std::sync::Arc<Mutex<bool>>,
    }

    /// A minimal provider on 127.0.0.1: discovery, jwks, token, userinfo.
    async fn fake() -> Fake {
        use axum::routing::{get, post};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let claims = std::sync::Arc::new(Mutex::new(json!({})));
        let userinfo = std::sync::Arc::new(Mutex::new(json!({})));
        let nonce = std::sync::Arc::new(Mutex::new(String::new()));
        let challenge = std::sync::Arc::new(Mutex::new(String::new()));
        let verifier_ok = std::sync::Arc::new(Mutex::new(false));
        let (i, c, u, n, ch, v) =
            (issuer.clone(), claims.clone(), userinfo.clone(), nonce.clone(), challenge.clone(), verifier_ok.clone());
        let token_nonce = nonce.clone();
        let app = axum::Router::new()
            .route(
                "/.well-known/openid-configuration",
                get(move || {
                    let i = i.clone();
                    async move {
                        axum::Json(json!({ "issuer": i, "authorization_endpoint": format!("{i}/authorize"),
                            "token_endpoint": format!("{i}/token"), "userinfo_endpoint": format!("{i}/userinfo"),
                            "jwks_uri": format!("{i}/jwks") }))
                    }
                }),
            )
            .route("/jwks", get(|| async { axum::Json(json!({ "keys": [jwk("k1")] })) }))
            .route(
                "/authorize",
                get(move |q: axum::extract::Query<HashMap<String, String>>| {
                    *n.lock().unwrap() = q["nonce"].clone();
                    *ch.lock().unwrap() = q["code_challenge"].clone();
                    async { "ok" }
                }),
            )
            .route(
                "/token",
                post(move |h: axum::http::HeaderMap, f: axum::extract::Form<HashMap<String, String>>| {
                    let basic =
                        format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("notario:s%2Bcret"));
                    let ok_client = h.get("authorization").and_then(|v| v.to_str().ok()) == Some(basic.as_str());
                    let ok_pkce = pkce_challenge(&f["code_verifier"]) == *challenge.lock().unwrap();
                    *v.lock().unwrap() = ok_pkce;
                    let mut cl = c.lock().unwrap().clone();
                    cl["nonce"] = json!(token_nonce.lock().unwrap().clone());
                    cl["exp"] = json!(crate::db::now() + 300);
                    cl["iat"] = json!(crate::db::now());
                    let body = json!({ "access_token": "at-1", "token_type": "Bearer", "id_token": token(&cl) });
                    async move {
                        if ok_client && f["code"] == "code-1" && f["grant_type"] == "authorization_code" {
                            (axum::http::StatusCode::OK, axum::Json(body))
                        } else {
                            (axum::http::StatusCode::BAD_REQUEST, axum::Json(json!({ "error": "invalid_grant" })))
                        }
                    }
                }),
            )
            .route(
                "/userinfo",
                get(move |h: axum::http::HeaderMap| {
                    let ok = h.get("authorization").and_then(|v| v.to_str().ok()) == Some("Bearer at-1");
                    let body = u.lock().unwrap().clone();
                    async move {
                        if ok {
                            (axum::http::StatusCode::OK, axum::Json(body))
                        } else {
                            (axum::http::StatusCode::UNAUTHORIZED, axum::Json(json!({})))
                        }
                    }
                }),
            );
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Fake { issuer, claims, userinfo, verifier_ok }
    }

    fn provider_for(f: &Fake) -> Provider {
        let cfg = OidcConfig { enabled: true, issuer: f.issuer.clone(), ..OidcConfig::default() };
        crate::tls::ensure_provider();
        let http = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();
        // '+' must reach the provider form-encoded inside the Basic credentials.
        Provider::with_client(&cfg, "https://notario.example.lan/auth/callback".into(), "s+cret".into(), http)
    }

    /// Start a login and play the browser's visit to the authorization endpoint.
    async fn begin(p: &Provider) -> (String, String) {
        let s = p.start("/certs".into()).await.unwrap();
        let url = url::Url::parse(&s.url).unwrap();
        let q: HashMap<String, String> = url.query_pairs().into_owned().collect();
        assert_eq!(q["response_type"], "code");
        assert_eq!(q["code_challenge_method"], "S256");
        assert_eq!(q["redirect_uri"], "https://notario.example.lan/auth/callback");
        reqwest::get(s.url.clone()).await.unwrap();
        (q["state"].clone(), s.binding)
    }

    #[tokio::test]
    async fn full_flow_against_a_fake_provider() {
        let f = fake().await;
        *f.claims.lock().unwrap() = json!({ "iss": f.issuer, "aud": [CID], "azp": CID, "sub": "u-123" });
        *f.userinfo.lock().unwrap() =
            json!({ "sub": "u-123", "preferred_username": "sam", "groups": ["notario-admins"] });
        let p = provider_for(&f);

        let (state, binding) = begin(&p).await;
        let id = p.finish(&state, "code-1", Some(&binding)).await.unwrap();
        assert!(*f.verifier_ok.lock().unwrap(), "PKCE verifier must match the challenge");
        assert_eq!((id.sub.as_str(), id.username.as_deref(), id.next.as_str()), ("u-123", Some("sam"), "/certs"));
        assert_eq!(id.groups, ["notario-admins"]);

        // The same state cannot be used twice.
        assert!(matches!(p.finish(&state, "code-1", Some(&binding)).await, Err(Error::Refused(_))));
    }

    #[tokio::test]
    async fn binding_cookie_and_state_are_required() {
        let f = fake().await;
        *f.claims.lock().unwrap() = json!({ "iss": f.issuer, "aud": [CID], "sub": "u-1" });
        *f.userinfo.lock().unwrap() = json!({ "sub": "u-1" });
        let p = provider_for(&f);

        let (state, _) = begin(&p).await;
        assert!(matches!(p.finish(&state, "code-1", Some("another-browser")).await, Err(Error::Refused(_))));
        let (state, _) = begin(&p).await;
        assert!(matches!(p.finish(&state, "code-1", None).await, Err(Error::Refused(_))));
        let (_, binding) = begin(&p).await;
        assert!(matches!(p.finish("made-up-state", "code-1", Some(&binding)).await, Err(Error::Refused(_))));
    }

    #[tokio::test]
    async fn provider_mistakes_are_reported() {
        let f = fake().await;
        let p = provider_for(&f);
        // Wrong code: the token endpoint's OAuth error comes through.
        *f.claims.lock().unwrap() = json!({ "iss": f.issuer, "aud": [CID], "sub": "u-1" });
        let (state, binding) = begin(&p).await;
        let e = p.finish(&state, "wrong", Some(&binding)).await.unwrap_err().to_string();
        assert!(e.contains("invalid_grant"), "{e}");
        // An id_token for another client.
        *f.claims.lock().unwrap() = json!({ "iss": f.issuer, "aud": ["other"], "sub": "u-1" });
        let (state, binding) = begin(&p).await;
        let e = p.finish(&state, "code-1", Some(&binding)).await.unwrap_err().to_string();
        assert!(e.contains("not issued for this client"), "{e}");
        // userinfo about someone else.
        *f.claims.lock().unwrap() = json!({ "iss": f.issuer, "aud": [CID], "sub": "u-1" });
        *f.userinfo.lock().unwrap() = json!({ "sub": "u-2" });
        let (state, binding) = begin(&p).await;
        let e = p.finish(&state, "code-1", Some(&binding)).await.unwrap_err().to_string();
        assert!(e.contains("another subject"), "{e}");
    }

    #[tokio::test]
    async fn discovery_issuer_must_match() {
        let f = fake().await;
        let cfg = OidcConfig { enabled: true, issuer: format!("{}/", f.issuer), ..OidcConfig::default() };
        crate::tls::ensure_provider();
        let p = Provider::with_client(&cfg, "https://x/cb".into(), "s".into(), reqwest::Client::new());
        let e = p.start("/".into()).await.err().unwrap().to_string();
        assert!(e.contains("issuer"), "{e}");
    }

    #[tokio::test]
    async fn unreachable_provider_is_a_provider_error() {
        let cfg = OidcConfig { enabled: true, issuer: "http://127.0.0.1:9".into(), ..OidcConfig::default() };
        crate::tls::ensure_provider();
        let p = Provider::with_client(&cfg, "https://x/cb".into(), "s".into(), reqwest::Client::new());
        assert!(matches!(p.start("/".into()).await, Err(Error::Provider(_))));
    }
}
