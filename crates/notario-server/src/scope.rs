//! API token scopes and constraints.
//!
//! A token carries a set of scopes (`read`, `issue`, `revoke`, `keys`, `audit`, or `*`) and
//! optional constraints: allowed profiles, allowed names, and a maximum validity. Name
//! constraints also restrict which existing certificates the token can see and act on.
//!
//! The SSH scopes (`ssh-user`, `ssh-host`) are *explicit*: `*` never includes them, so tokens
//! made before they existed don't gain SSH powers. `ssh-user` is for people only (web and
//! command-line sessions get it from their roles); tokens can have `ssh-host`.
//!
//! `sign` (managed code-signing keys) is explicit too. A token with it may sign with its
//! team's keys, or with the keys listed in its `signing_keys`; a global token must list them.

use crate::clientip::Cidr;
use crate::db::CertRow;
use crate::error::{ServiceError, ServiceResult};
use notario_core::{LeafRequest, Profile};
use serde::Serialize;
use std::net::IpAddr;
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Read,
    Issue,
    Revoke,
    Keys,
    Audit,
    /// Get an SSH user certificate for yourself (people only).
    SshUser,
    /// Get SSH host certificates for allowed names.
    SshHost,
    /// Sign digests with managed code-signing keys.
    Sign,
}

impl Scope {
    /// The scopes `*` stands for.
    pub const ALL: [Scope; 5] = [Scope::Read, Scope::Issue, Scope::Revoke, Scope::Keys, Scope::Audit];
    /// Scopes that must be named; `*` doesn't include them.
    pub const EXPLICIT: [Scope; 3] = [Scope::SshUser, Scope::SshHost, Scope::Sign];
    /// Explicit scopes an API token may be given.
    pub const TOKEN_EXPLICIT: [Scope; 2] = [Scope::SshHost, Scope::Sign];
    /// Everything a token may be given.
    pub const TOKEN: [Scope; 7] =
        [Scope::Read, Scope::Issue, Scope::Revoke, Scope::Keys, Scope::Audit, Scope::SshHost, Scope::Sign];

    pub fn as_str(self) -> &'static str {
        match self {
            Scope::Read => "read",
            Scope::Issue => "issue",
            Scope::Revoke => "revoke",
            Scope::Keys => "keys",
            Scope::Audit => "audit",
            Scope::SshUser => "ssh-user",
            Scope::SshHost => "ssh-host",
            Scope::Sign => "sign",
        }
    }

    /// Not part of `*`.
    pub fn is_explicit(self) -> bool {
        Scope::EXPLICIT.contains(&self)
    }

    pub fn describe(self) -> &'static str {
        match self {
            Scope::Read => "list and download certificates (no keys)",
            Scope::Issue => "issue and renew certificates",
            Scope::Revoke => "revoke certificates",
            Scope::Keys => "download stored private keys and PFX files",
            Scope::Audit => "read the audit log",
            Scope::SshUser => "get an SSH user certificate for yourself",
            Scope::SshHost => "get SSH host certificates for the allowed names (not part of everything)",
            Scope::Sign => "sign with managed code-signing keys (not part of everything)",
        }
    }
}

impl FromStr for Scope {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        Scope::ALL
            .into_iter()
            .chain(Scope::EXPLICIT)
            .find(|x| x.as_str() == s.trim())
            .ok_or_else(|| format!("unknown scope '{s}' (read, issue, revoke, keys, audit, ssh-host, sign, *)"))
    }
}

/// An allowed name: `nas.lan`, `*.k8s.lan` (any name below k8s.lan), or `10.0.5.0/24`.
#[derive(Debug, Clone)]
pub enum NamePattern {
    Exact(String),
    /// Matches names that end with `.<suffix>`.
    Suffix(String),
    Net(Cidr),
}

impl FromStr for NamePattern {
    type Err = String;
    fn from_str(raw: &str) -> Result<Self, String> {
        let s = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if s.is_empty() {
            return Err("empty name pattern".into());
        }
        if s.contains('/') || s.parse::<IpAddr>().is_ok() {
            return s.parse::<Cidr>().map(NamePattern::Net);
        }
        if let Some(rest) = s.strip_prefix("*.") {
            notario_core::names::validate_dns_name(rest).map_err(|e| e.to_string())?;
            if !rest.contains('.') && rest.len() < 2 {
                return Err(format!("pattern '{raw}' is too broad"));
            }
            return Ok(NamePattern::Suffix(rest.to_string()));
        }
        if s.contains('*') {
            return Err(format!("pattern '{raw}': '*' is only allowed as a leading '*.'"));
        }
        notario_core::names::validate_dns_name(&s).map_err(|e| e.to_string())?;
        Ok(NamePattern::Exact(s))
    }
}

impl NamePattern {
    /// Every name this pattern matches is also matched by `bound`.
    pub fn covered_by(&self, bound: &NamePattern) -> bool {
        match (self, bound) {
            (NamePattern::Exact(e), b @ (NamePattern::Exact(_) | NamePattern::Suffix(_))) => b.matches(e),
            (NamePattern::Suffix(s), NamePattern::Suffix(b)) => s == b || s.ends_with(&format!(".{b}")),
            (NamePattern::Net(n), NamePattern::Net(b)) => b.covers(n),
            _ => false,
        }
    }

    pub fn matches(&self, name: &str) -> bool {
        let n = name.trim().trim_end_matches('.').to_ascii_lowercase();
        let ip = n.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>().ok();
        match (self, ip) {
            (NamePattern::Net(c), Some(ip)) => c.contains(ip),
            (NamePattern::Net(_), None) | (_, Some(_)) => false,
            (NamePattern::Exact(e), None) => n == *e,
            (NamePattern::Suffix(sfx), None) => n.len() > sfx.len() + 1 && n.ends_with(&format!(".{sfx}")),
        }
    }
}

/// What a token may do, as stored on the token.
#[derive(Debug, Clone, Default, Serialize)]
pub struct TokenSpec {
    /// Scope names, or `["*"]`.
    pub scopes: Vec<String>,
    pub profiles: Option<Vec<String>>,
    pub name_patterns: Option<Vec<String>>,
    pub max_days: Option<u32>,
    pub expires_at: Option<i64>,
    /// Signing keys a token with `sign` may use; `None` = its team's keys (none for a global
    /// token).
    pub signing_keys: Option<Vec<String>>,
}

impl TokenSpec {
    /// Check every field and normalise lists (trim, dedupe, empty list → `None`).
    pub fn validate(mut self) -> Result<Self, String> {
        let mut scopes: Vec<String> =
            self.scopes.iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        scopes.sort();
        scopes.dedup();
        if scopes.is_empty() {
            return Err("choose at least one scope".into());
        }
        for s in scopes.iter().filter(|s| *s != "*") {
            if s.parse::<Scope>()? == Scope::SshUser {
                return Err("SSH user certificates are for people, not tokens: use `notario login --web`".into());
            }
        }
        if scopes.iter().any(|s| s == "*") {
            // `*` covers the classic scopes; explicit ones stay listed.
            let explicit = scopes.iter().filter(|s| s.parse::<Scope>().is_ok_and(Scope::is_explicit)).cloned();
            scopes = std::iter::once("*".to_string()).chain(explicit).collect();
        }
        self.scopes = scopes;
        let clean = |v: Option<Vec<String>>| -> Option<Vec<String>> {
            let v: Vec<String> = v?.iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
            (!v.is_empty()).then_some(v)
        };
        self.profiles = clean(self.profiles);
        if let Some(ps) = &self.profiles {
            for p in ps {
                p.parse::<Profile>().map_err(|e| e.to_string())?;
            }
        }
        self.name_patterns = clean(self.name_patterns);
        if let Some(ps) = &self.name_patterns {
            for p in ps {
                p.parse::<NamePattern>()?;
            }
        }
        if self.max_days == Some(0) {
            self.max_days = None;
        }
        self.signing_keys = clean(self.signing_keys).map(|mut v| {
            v.sort();
            v.dedup();
            v
        });
        if let Some(keys) = &self.signing_keys {
            for k in keys {
                crate::codesign::validate_name(k)?;
            }
            if !self.scopes.iter().any(|s| s == "sign") {
                return Err("signing keys only make sense with the 'sign' scope".into());
            }
        }
        Ok(self)
    }

    /// A token that may sign must say with which keys, unless its team's keys are meant.
    pub fn check_signing(&self, team_token: bool) -> Result<(), String> {
        if !team_token && self.scopes.iter().any(|s| s == "sign") && self.signing_keys.is_none() {
            return Err("a global token with the 'sign' scope must list its signing keys".into());
        }
        Ok(())
    }

    /// Validate a team's policy: like a token spec, but names are required (a team owns the
    /// certificates whose names all match them) and scopes come from roles, not the policy.
    pub fn validate_team(mut self) -> Result<Self, String> {
        self.scopes = vec!["*".into()];
        self.expires_at = None;
        let s = self.validate()?;
        if s.name_patterns.is_none() {
            return Err("a team needs at least one name pattern, e.g. *.payments.lan or 10.20.0.0/16".into());
        }
        Ok(s)
    }

    /// Check that this (validated) spec asks for no more than `bound` allows, with scopes
    /// limited to `allowed_scopes`. Lists left empty inherit the bound (team tokens are also
    /// checked against their team on every call, so the team always has the last word).
    pub fn is_subset_of(&self, bound: &TokenSpec, allowed_scopes: &[Scope]) -> Result<(), String> {
        for s in &self.scopes {
            let ok = if s == "*" {
                Scope::ALL.iter().all(|x| allowed_scopes.contains(x))
            } else {
                s.parse::<Scope>().is_ok_and(|x| allowed_scopes.contains(&x))
            };
            if !ok {
                return Err(format!("scope '{s}' is not allowed here"));
            }
        }
        if let (Some(mine), Some(theirs)) = (&self.profiles, &bound.profiles)
            && let Some(p) = mine.iter().find(|p| !theirs.contains(p))
        {
            return Err(format!("profile '{p}' is outside the team's profiles ({})", theirs.join(", ")));
        }
        if let (Some(mine), Some(theirs)) = (&self.name_patterns, &bound.name_patterns) {
            let bounds: Vec<NamePattern> = theirs.iter().filter_map(|p| p.parse().ok()).collect();
            for p in mine {
                let pat: NamePattern = p.parse()?;
                if !bounds.iter().any(|b| pat.covered_by(b)) {
                    return Err(format!("'{p}' is outside the team's names ({})", theirs.join(", ")));
                }
            }
        }
        if let (Some(mine), Some(theirs)) = (self.max_days, bound.max_days)
            && mine > theirs
        {
            return Err(format!("maximum validity {mine} days is above the team's {theirs}"));
        }
        Ok(())
    }

    pub fn is_full(&self) -> bool {
        self.scopes.iter().any(|s| s == "*")
            && self.profiles.is_none()
            && self.name_patterns.is_none()
            && self.max_days.is_none()
    }

    /// One-line summary for listings.
    pub fn summary(&self) -> String {
        let scopes =
            self.scopes.iter().map(|s| if s == "*" { "all scopes" } else { s.as_str() }).collect::<Vec<_>>().join(", ");
        match self.limits() {
            Some(l) => format!("{scopes} · {l}"),
            None => scopes,
        }
    }

    /// Profiles, names and validity, or `None` without limits.
    pub fn limits(&self) -> Option<String> {
        let mut parts = Vec::new();
        if let Some(p) = &self.profiles {
            parts.push(format!("profiles: {}", p.join(", ")));
        }
        if let Some(n) = &self.name_patterns {
            parts.push(format!("names: {}", n.join(", ")));
        }
        if let Some(d) = self.max_days {
            parts.push(format!("≤ {d} days"));
        }
        if let Some(k) = &self.signing_keys {
            parts.push(format!("signing keys: {}", k.join(", ")));
        }
        (!parts.is_empty()).then(|| parts.join(" · "))
    }
}

/// A token's effective policy, checked on every API call.
#[derive(Debug, Clone)]
pub struct TokenPolicy {
    pub name: String,
    pub spec: TokenSpec,
    all: bool,
    scopes: Vec<Scope>,
    profiles: Option<Vec<Profile>>,
    patterns: Option<Vec<NamePattern>>,
}

impl TokenPolicy {
    /// Build from a stored spec. Invalid stored entries are dropped (and make the token
    /// stricter, never looser: an unparsable pattern matches nothing).
    pub fn new(name: &str, spec: TokenSpec) -> Self {
        let all = spec.scopes.iter().any(|s| s == "*");
        let scopes = spec.scopes.iter().filter_map(|s| s.parse().ok()).collect();
        let profiles = spec.profiles.as_ref().map(|v| v.iter().filter_map(|p| p.parse().ok()).collect());
        let patterns = spec.name_patterns.as_ref().map(|v| v.iter().filter_map(|p| p.parse().ok()).collect());
        TokenPolicy { name: name.to_string(), spec, all, scopes, profiles, patterns }
    }

    pub fn has(&self, s: Scope) -> bool {
        self.scopes.contains(&s) || (self.all && !s.is_explicit())
    }

    pub fn max_days(&self) -> Option<u32> {
        self.spec.max_days
    }

    pub fn has_name_constraints(&self) -> bool {
        self.patterns.is_some()
    }

    pub fn name_allowed(&self, name: &str) -> bool {
        match &self.patterns {
            None => true,
            Some(p) => p.iter().any(|p| p.matches(name)),
        }
    }

    pub fn profile_allowed(&self, p: Profile) -> bool {
        self.profiles.as_ref().is_none_or(|ps| ps.contains(&p))
    }

    /// The signing-key list allows this key (no list: every key the grant otherwise reaches).
    pub fn signing_key_allowed(&self, name: &str) -> bool {
        self.spec.signing_keys.as_ref().is_none_or(|v| v.iter().any(|k| k == name))
    }

    /// The names a certificate is "for": its SANs, plus the CN where it matters. For TLS
    /// server certificates notario-core adds a DNS- or IP-looking CN to the SANs, so it counts
    /// too; for client and code-signing certificates the CN is the identity.
    fn names_for(profile: Profile, cn: &str, sans: impl IntoIterator<Item = String>) -> Vec<String> {
        let mut v: Vec<String> = sans.into_iter().collect();
        let cn = cn.trim();
        let counts = match profile {
            Profile::TlsServer => notario_core::names::San::parse(cn).is_ok(),
            _ => !cn.is_empty(),
        };
        if counts && !v.iter().any(|n| n.eq_ignore_ascii_case(cn)) {
            v.push(cn.to_string());
        }
        v
    }

    /// Check a request that is about to be signed.
    pub fn check_request(&self, req: &LeafRequest) -> ServiceResult<()> {
        if !self.profile_allowed(req.profile) {
            return Err(ServiceError::forbidden(format!(
                "token '{}' may not issue {} certificates",
                self.name,
                req.profile.as_str()
            )));
        }
        if let Some(max) = self.spec.max_days
            && req.days > max
        {
            return Err(ServiceError::forbidden(format!(
                "token '{}' may issue certificates for at most {max} days (requested {})",
                self.name, req.days
            )));
        }
        if self.patterns.is_some() {
            let names = Self::names_for(req.profile, &req.subject.common_name, req.sans.iter().map(|s| s.value()));
            if names.is_empty() {
                return Err(ServiceError::forbidden(format!("token '{}' requires named certificates", self.name)));
            }
            if let Some(bad) = names.iter().find(|n| !self.name_allowed(n)) {
                return Err(ServiceError::forbidden(format!(
                    "token '{}' may not issue for '{bad}' (allowed: {})",
                    self.name,
                    self.spec.name_patterns.as_deref().unwrap_or_default().join(", ")
                )));
            }
        }
        Ok(())
    }

    /// May this token see / act on an existing certificate?
    pub fn allows_cert(&self, c: &CertRow) -> bool {
        let Ok(profile) = c.profile.parse::<Profile>() else { return false };
        if !self.profile_allowed(profile) {
            return false;
        }
        if self.patterns.is_none() {
            return true;
        }
        let names = Self::names_for(profile, &c.common_name, c.sans_vec());
        !names.is_empty() && names.iter().all(|n| self.name_allowed(n))
    }
}

/// Parse an expiry: `never`, `90d`, `12h`, `2w`, `1y`, `2027-01-31`, or RFC 3339.
pub fn parse_expiry(s: &str, now: i64) -> Result<Option<i64>, String> {
    let s = s.trim();
    if s.is_empty() || s == "never" {
        return Ok(None);
    }
    if let Some(unit) = s.chars().last().filter(|c| "hdwy".contains(*c))
        && let Ok(n) = s[..s.len() - 1].parse::<i64>()
    {
        if n <= 0 {
            return Err(format!("invalid expiry '{s}'"));
        }
        let mul = match unit {
            'h' => 3600,
            'd' => 86400,
            'w' => 7 * 86400,
            _ => 365 * 86400,
        };
        return Ok(Some(now + n * mul));
    }
    if let Ok(t) = time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339) {
        return Ok(Some(t.unix_timestamp()));
    }
    let fmt = time::macros::format_description!("[year]-[month]-[day]");
    match time::Date::parse(s, &fmt) {
        // Valid through the end of that day (UTC).
        Ok(d) => Ok(Some(d.midnight().assume_utc().unix_timestamp() + 86400)),
        Err(_) => Err(format!("invalid expiry '{s}': use never, 90d, 12h, 2w, 1y or YYYY-MM-DD")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use notario_core::Subject;
    use notario_core::names::parse_sans;

    fn policy(
        scopes: &[&str],
        profiles: Option<&[&str]>,
        names: Option<&[&str]>,
        max_days: Option<u32>,
    ) -> TokenPolicy {
        let spec = TokenSpec {
            scopes: scopes.iter().map(|s| s.to_string()).collect(),
            profiles: profiles.map(|v| v.iter().map(|s| s.to_string()).collect()),
            name_patterns: names.map(|v| v.iter().map(|s| s.to_string()).collect()),
            max_days,
            expires_at: None,
            signing_keys: None,
        }
        .validate()
        .unwrap();
        TokenPolicy::new("t", spec)
    }

    fn req(profile: Profile, cn: &str, sans: &[&str], days: u32) -> LeafRequest {
        LeafRequest {
            profile,
            subject: Subject { common_name: cn.into(), ..Default::default() },
            sans: parse_sans(sans.iter().copied()).unwrap(),
            days,
            client_auth: false,
        }
    }

    #[test]
    fn patterns() {
        let p: NamePattern = "*.k8s.lan".parse().unwrap();
        assert!(p.matches("a.k8s.lan"));
        assert!(p.matches("a.b.k8s.lan"));
        assert!(p.matches("*.k8s.lan"));
        assert!(p.matches("A.K8S.LAN."));
        assert!(!p.matches("k8s.lan"));
        assert!(!p.matches("evilk8s.lan"));
        assert!(!p.matches("10.0.0.1"));

        let e: NamePattern = "nas.lan".parse().unwrap();
        assert!(e.matches("nas.lan"));
        assert!(!e.matches("x.nas.lan"));

        let n: NamePattern = "10.0.5.0/24".parse().unwrap();
        assert!(n.matches("10.0.5.9"));
        assert!(!n.matches("10.0.6.1"));
        assert!(!n.matches("nas.lan"));
        let one: NamePattern = "10.0.0.2".parse().unwrap();
        assert!(one.matches("10.0.0.2") && !one.matches("10.0.0.3"));

        assert!("*".parse::<NamePattern>().is_err());
        assert!("a.*.lan".parse::<NamePattern>().is_err());
        assert!("*.x".parse::<NamePattern>().is_err());
        assert!("10.0.0.0/99".parse::<NamePattern>().is_err());
    }

    #[test]
    fn coverage() {
        let p = |s: &str| s.parse::<NamePattern>().unwrap();
        assert!(p("*.a.corp").covered_by(&p("*.corp")));
        assert!(p("*.corp").covered_by(&p("*.corp")));
        assert!(!p("*.corp").covered_by(&p("*.a.corp")));
        assert!(!p("*.xa.corp").covered_by(&p("*.a.corp")));
        assert!(p("x.a.corp").covered_by(&p("*.a.corp")));
        assert!(!p("a.corp").covered_by(&p("*.a.corp")));
        assert!(p("nas.lan").covered_by(&p("nas.lan")) && !p("nas.lan").covered_by(&p("nas2.lan")));
        assert!(!p("*.a.corp").covered_by(&p("x.a.corp")));
        assert!(p("10.20.1.0/24").covered_by(&p("10.20.0.0/16")));
        assert!(!p("10.20.0.0/16").covered_by(&p("10.20.1.0/24")));
        assert!(p("10.20.1.7").covered_by(&p("10.20.0.0/16")));
        assert!(!p("10.21.0.0/24").covered_by(&p("10.20.0.0/16")));
        assert!(!p("fd00::/64").covered_by(&p("10.0.0.0/8")));
        // Different kinds never cover each other.
        assert!(!p("10.20.1.7").covered_by(&p("*.corp")) && !p("x.corp").covered_by(&p("10.0.0.0/8")));

        let team = TokenSpec {
            profiles: Some(vec!["tls-server".into()]),
            name_patterns: Some(vec!["*.payments.lan".into(), "10.20.0.0/16".into()]),
            max_days: Some(90),
            ..Default::default()
        }
        .validate_team()
        .unwrap();
        let tok = |scopes: &[&str], profiles: Option<&[&str]>, names: Option<&[&str]>, max: Option<u32>| {
            TokenSpec {
                scopes: scopes.iter().map(|s| s.to_string()).collect(),
                profiles: profiles.map(|v| v.iter().map(|s| s.to_string()).collect()),
                name_patterns: names.map(|v| v.iter().map(|s| s.to_string()).collect()),
                max_days: max,
                expires_at: None,
                signing_keys: None,
            }
            .validate()
            .unwrap()
        };
        let all = Scope::ALL;
        assert!(
            tok(&["read", "issue"], None, Some(&["*.ci.payments.lan"]), Some(30)).is_subset_of(&team, &all).is_ok()
        );
        assert!(tok(&["*"], None, None, None).is_subset_of(&team, &all).is_ok());
        assert!(tok(&["read"], None, Some(&["*.lan"]), None).is_subset_of(&team, &all).is_err());
        assert!(tok(&["read"], None, Some(&["10.20.3.0/24"]), None).is_subset_of(&team, &all).is_ok());
        assert!(tok(&["read"], Some(&["code-signing"]), None, None).is_subset_of(&team, &all).is_err());
        assert!(tok(&["read"], None, None, Some(365)).is_subset_of(&team, &all).is_err());
        assert!(tok(&["keys"], None, None, None).is_subset_of(&team, &[Scope::Read]).is_err());
        assert!(tok(&["*"], None, None, None).is_subset_of(&team, &[Scope::Read]).is_err());
    }

    #[test]
    fn scopes() {
        let all = policy(&["*"], None, None, None);
        assert!(Scope::ALL.iter().all(|s| all.has(*s)));
        assert!(all.spec.is_full());
        let ro = policy(&["read"], None, None, None);
        assert!(ro.has(Scope::Read) && !ro.has(Scope::Issue));
        assert!(TokenSpec { scopes: vec!["bogus".into()], ..Default::default() }.validate().is_err());
        assert!(TokenSpec { scopes: vec![], ..Default::default() }.validate().is_err());
        let star = TokenSpec { scopes: vec!["read".into(), "*".into()], ..Default::default() }.validate().unwrap();
        assert_eq!(star.scopes, vec!["*"]);
        // `*` never includes the SSH scopes; ssh-host must be named, ssh-user is for people.
        assert!(!all.has(Scope::SshUser) && !all.has(Scope::SshHost));
        let host = TokenSpec { scopes: vec!["ssh-host".into(), "*".into()], ..Default::default() }.validate().unwrap();
        assert_eq!(host.scopes, vec!["*", "ssh-host"]);
        let hp = TokenPolicy::new("h", host);
        assert!(hp.has(Scope::SshHost) && hp.has(Scope::Keys) && !hp.has(Scope::SshUser));
        assert_eq!(hp.spec.summary(), "all scopes, ssh-host");
        let only = policy(&["ssh-host"], None, None, None);
        assert!(only.has(Scope::SshHost) && !only.has(Scope::Read));
        let e = TokenSpec { scopes: vec!["ssh-user".into()], ..Default::default() }.validate().unwrap_err();
        assert!(e.contains("for people"), "{e}");
    }

    #[test]
    fn request_checks() {
        let p = policy(&["issue"], Some(&["tls-server"]), Some(&["*.k8s.lan", "10.0.5.0/24"]), Some(90));
        assert!(p.check_request(&req(Profile::TlsServer, "a.k8s.lan", &["a.k8s.lan", "10.0.5.4"], 90)).is_ok());
        // One SAN outside the patterns is enough to refuse.
        assert!(p.check_request(&req(Profile::TlsServer, "a.k8s.lan", &["a.k8s.lan", "nas.lan"], 30)).is_err());
        // Too long.
        assert!(p.check_request(&req(Profile::TlsServer, "a.k8s.lan", &["a.k8s.lan"], 91)).is_err());
        // Wrong profile.
        assert!(p.check_request(&req(Profile::TlsClient, "a.k8s.lan", &[], 30)).is_err());
        // A friendly tls-server CN is not checked; a DNS-looking one becomes a SAN, so it is.
        assert!(p.check_request(&req(Profile::TlsServer, "Friendly Name", &["b.k8s.lan"], 30)).is_ok());
        assert!(p.check_request(&req(Profile::TlsServer, "c.k8s.lan", &[], 30)).is_ok());
        assert!(p.check_request(&req(Profile::TlsServer, "nas.lan", &["b.k8s.lan"], 30)).is_err());

        // For client and code-signing certificates the CN is the identity.
        let c = policy(&["issue"], None, Some(&["*.users.lan"]), None);
        assert!(c.check_request(&req(Profile::TlsClient, "bob.users.lan", &[], 30)).is_ok());
        assert!(c.check_request(&req(Profile::TlsClient, "Homelab Admin", &[], 30)).is_err());
        assert!(c.check_request(&req(Profile::CodeSigning, "Homelab Code Signing", &[], 30)).is_err());

        // Unconstrained token: anything goes.
        let all = policy(&["*"], None, None, None);
        assert!(all.check_request(&req(Profile::CodeSigning, "Homelab Code Signing", &[], 1000)).is_ok());
    }

    #[test]
    fn cert_visibility() {
        let row = |profile: &str, cn: &str, sans: &[&str]| CertRow {
            id: 1,
            serial: "01".into(),
            profile: profile.into(),
            common_name: cn.into(),
            sans: serde_json::to_string(sans).unwrap(),
            subject: String::new(),
            not_before: 0,
            not_after: 0,
            sha256: String::new(),
            key_type: String::new(),
            pem: String::new(),
            key_enc: None,
            source: "api".into(),
            requested_by: String::new(),
            acme_account_id: None,
            renewed_from: None,
            revoked_at: None,
            revocation_reason: None,
            invalidity_at: None,
            created_at: 0,
            exportable: true,
        };
        let p = policy(&["read"], Some(&["tls-server"]), Some(&["*.k8s.lan"]), None);
        assert!(p.allows_cert(&row("tls-server", "a.k8s.lan", &["a.k8s.lan"])));
        assert!(!p.allows_cert(&row("tls-server", "a.k8s.lan", &["a.k8s.lan", "nas.lan"])));
        assert!(!p.allows_cert(&row("tls-client", "a.k8s.lan", &[])));
        assert!(policy(&["read"], None, None, None).allows_cert(&row("code-signing", "X", &[])));
    }

    #[test]
    fn expiry() {
        let now = 1_000_000;
        assert_eq!(parse_expiry("never", now).unwrap(), None);
        assert_eq!(parse_expiry("", now).unwrap(), None);
        assert_eq!(parse_expiry("90d", now).unwrap(), Some(now + 90 * 86400));
        assert_eq!(parse_expiry("12h", now).unwrap(), Some(now + 12 * 3600));
        assert_eq!(parse_expiry("1y", now).unwrap(), Some(now + 365 * 86400));
        assert_eq!(parse_expiry("1970-01-02", now).unwrap(), Some(2 * 86400));
        assert!(parse_expiry("0d", now).is_err());
        assert!(parse_expiry("soon", now).is_err());
    }
}
