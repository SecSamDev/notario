//! Authorization: who may do what, to which certificates and names.
//!
//! A [`Principal`] (a web user, an API token or an ACME account) holds one [`Grant`] per
//! source of power: one per team membership, or a single global grant. A grant is a stack of
//! [`TokenPolicy`] layers that must *all* agree (a team token is limited by its own spec and
//! by its team). An action is allowed when a *single* grant has the scope and allows the
//! certificate or name. Grants are never merged: a viewer in team A who is an operator in
//! team B must not be able to revoke A's certificates.

use crate::db::{CertRow, Membership, Team};
use crate::error::{ServiceError, ServiceResult};
use crate::scope::{Scope, TokenPolicy, TokenSpec};
use notario_core::{LeafRequest, Profile};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Web,
    Token,
    Acme,
}

/// A user's role within a team.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Viewer,
    Operator,
    Admin,
}

impl Role {
    pub const ALL: [Role; 3] = [Role::Viewer, Role::Operator, Role::Admin];

    pub fn as_str(self) -> &'static str {
        match self {
            Role::Viewer => "viewer",
            Role::Operator => "operator",
            Role::Admin => "admin",
        }
    }

    pub fn describe(self) -> &'static str {
        match self {
            Role::Viewer => "see the team's certificates; SSH certificates for their own user name",
            Role::Operator => {
                "issue, renew and revoke them; read the team's audit log; SSH logins as the team's principals; SSH host certificates"
            }
            Role::Admin => {
                "operator, plus stored keys / PFX, members, team tokens and EAB keys; signs with and approves for the team's signing keys"
            }
        }
    }

    /// Scopes this role has within its team's names and profiles.
    pub fn scopes(self) -> &'static [&'static str] {
        match self {
            Role::Viewer => &["read", "ssh-user"],
            Role::Operator => &["read", "issue", "revoke", "audit", "ssh-user", "ssh-host"],
            Role::Admin => &["read", "issue", "revoke", "audit", "keys", "ssh-user", "ssh-host", "sign"],
        }
    }
}

impl std::str::FromStr for Role {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        Role::ALL
            .into_iter()
            .find(|r| r.as_str() == s.trim())
            .ok_or_else(|| format!("unknown role '{s}' (viewer, operator, admin)"))
    }
}

/// One source of power: a team membership, a token, or global admin rights.
#[derive(Debug, Clone)]
pub struct Grant {
    /// `(id, name)` of the team the grant comes from; `None` for global grants.
    pub team: Option<(i64, String)>,
    /// Every layer must allow an action. No layers = unrestricted.
    pub layers: Vec<TokenPolicy>,
}

impl Grant {
    pub fn unrestricted() -> Self {
        Grant { team: None, layers: Vec::new() }
    }

    /// What a member with `role` may do in `team`.
    pub fn team(team: &Team, role: Role) -> Self {
        Grant {
            team: Some((team.id, team.name.clone())),
            layers: vec![TokenPolicy::new(&team.name, team.spec(role.scopes()))],
        }
    }

    pub fn has(&self, s: Scope) -> bool {
        self.layers.iter().all(|l| l.has(s))
    }

    pub fn allows_cert(&self, c: &CertRow) -> bool {
        self.layers.iter().all(|l| l.allows_cert(c))
    }

    pub fn name_allowed(&self, name: &str) -> bool {
        self.layers.iter().all(|l| l.name_allowed(name))
    }

    /// The smallest `max_days` of all layers.
    pub fn max_days(&self) -> Option<u32> {
        self.layers.iter().filter_map(TokenPolicy::max_days).min()
    }

    /// No name or profile constraints in any layer.
    pub fn is_unconstrained(&self) -> bool {
        self.layers.iter().all(|l| !l.has_name_constraints() && l.spec.profiles.is_none())
    }

    fn check_request(&self, req: &LeafRequest) -> ServiceResult<()> {
        self.layers.iter().try_for_each(|l| l.check_request(req))
    }

    pub fn profile_allowed(&self, p: Profile) -> bool {
        self.layers.iter().all(|l| l.profile_allowed(p))
    }

    /// May sign with this managed key: the grant has `sign` and reaches the key. A team grant
    /// reaches its own team's keys; a global grant reaches every key when unrestricted (an
    /// administrator), or the keys its token lists.
    pub fn allows_signing_key(&self, key_name: &str, key_team: Option<i64>) -> bool {
        if !self.has(Scope::Sign) {
            return false;
        }
        let listed = self.layers.iter().all(|l| l.signing_key_allowed(key_name));
        match &self.team {
            Some((id, _)) => key_team == Some(*id) && listed,
            None => self.layers.is_empty() || (listed && self.layers.iter().any(|l| l.spec.signing_keys.is_some())),
        }
    }

    /// Names, profiles and validity of every layer, e.g. for the issue form.
    pub fn limits(&self) -> String {
        let mut parts = Vec::new();
        for l in &self.layers {
            let s = &l.spec;
            if let Some(n) = &s.name_patterns {
                parts.push(format!("names: {}", n.join(", ")));
            }
            if let Some(p) = &s.profiles {
                parts.push(format!("profiles: {}", p.join(", ")));
            }
            if let Some(d) = s.max_days {
                parts.push(format!("≤ {d} days"));
            }
        }
        if parts.is_empty() { "no limits".into() } else { parts.join(" · ") }
    }
}

/// An authenticated caller and everything it may do.
#[derive(Debug, Clone)]
pub struct Principal {
    /// User name, token name or ACME account id.
    pub name: String,
    pub kind: Kind,
    /// Global administrator (web users only).
    pub admin: bool,
    pub grants: Vec<Grant>,
    /// Teams this principal administers (members, team tokens, EAB keys).
    pub team_admin_of: Vec<i64>,
}

impl Principal {
    /// Unrestricted.
    pub fn admin(name: &str, kind: Kind) -> Self {
        Principal {
            name: name.to_string(),
            kind,
            admin: true,
            grants: vec![Grant::unrestricted()],
            team_admin_of: Vec::new(),
        }
    }

    /// A web user: global admin, or one grant per team membership. Unreadable roles grant
    /// nothing.
    pub fn from_memberships(name: &str, admin: bool, memberships: &[Membership]) -> Self {
        if admin {
            return Principal::admin(name, Kind::Web);
        }
        let mut grants = Vec::new();
        let mut team_admin_of = Vec::new();
        for m in memberships {
            let Ok(role) = m.role.parse::<Role>() else { continue };
            if role == Role::Admin {
                team_admin_of.push(m.team.id);
            }
            grants.push(Grant::team(&m.team, role));
        }
        Principal { name: name.to_string(), kind: Kind::Web, admin: false, grants, team_admin_of }
    }

    /// May manage this team's members (and, later, its credentials).
    pub fn manages_team(&self, team_id: i64) -> bool {
        self.admin || self.team_admin_of.contains(&team_id)
    }

    /// An API token, limited by its own spec and, for team tokens, by its team (checked on
    /// every call, so narrowing a team narrows its tokens at once).
    pub fn from_token(name: &str, spec: TokenSpec, team: Option<&Team>) -> Self {
        let mut layers = vec![TokenPolicy::new(name, spec)];
        if let Some(t) = team {
            // The team limits names, not scopes: the explicit scopes are named because `*`
            // excludes them.
            layers.push(TokenPolicy::new(&t.name, t.spec(&["*", "ssh-host", "sign"])));
        }
        Principal {
            name: name.to_string(),
            kind: Kind::Token,
            admin: false,
            grants: vec![Grant { team: team.map(|t| (t.id, t.name.clone())), layers }],
            team_admin_of: Vec::new(),
        }
    }

    /// An ACME account registered with a team's EAB key: it may order TLS server
    /// certificates for the team's names.
    pub fn from_acme(account_id: i64, team: &Team) -> Self {
        Principal {
            name: account_id.to_string(),
            kind: Kind::Acme,
            admin: false,
            grants: vec![Grant::team(team, Role::Operator)],
            team_admin_of: Vec::new(),
        }
    }

    /// May sign with this managed key (some single grant allows it).
    pub fn may_sign(&self, key_name: &str, key_team: Option<i64>) -> bool {
        self.grants.iter().any(|g| g.allows_signing_key(key_name, key_team))
    }

    /// May approve signing requests for a key of this team: a person (web or command-line
    /// session) who is an administrator or an admin of the key's team. Tokens never approve.
    pub fn may_approve(&self, key_team: Option<i64>) -> bool {
        self.kind == Kind::Web && (self.admin || key_team.is_some_and(|t| self.team_admin_of.contains(&t)))
    }

    /// The longest validity some issuing grant allows; `None` when one has no limit. ACME
    /// clients can't choose a validity, so ACME caps its default to this.
    pub fn issue_max_days(&self) -> Option<u32> {
        let mut max = Some(0);
        for g in self.grants.iter().filter(|g| g.has(Scope::Issue)) {
            max = match (max, g.max_days()) {
                (Some(m), Some(d)) => Some(m.max(d)),
                _ => None,
            };
        }
        max.filter(|m| *m > 0)
    }

    fn who(&self) -> String {
        match self.kind {
            Kind::Web => format!("user '{}'", self.name),
            Kind::Token => format!("token '{}'", self.name),
            Kind::Acme => format!("ACME account {}", self.name),
        }
    }

    /// The audit action recorded when this principal is refused something.
    pub fn deny_action(&self) -> &'static str {
        match self.kind {
            Kind::Token => "token.denied",
            Kind::Web | Kind::Acme => "access.denied",
        }
    }

    /// Some grant has the scope (for something).
    pub fn has(&self, s: Scope) -> bool {
        self.grants.iter().any(|g| g.has(s))
    }

    pub fn require(&self, s: Scope) -> ServiceResult<()> {
        if self.has(s) {
            return Ok(());
        }
        Err(ServiceError::forbidden(match self.kind {
            Kind::Token => format!("token '{}' does not have the '{}' scope", self.name, s.as_str()),
            _ => format!("{} does not have the '{}' permission", self.who(), s.as_str()),
        }))
    }

    /// A single grant has the scope and allows this certificate.
    pub fn allows_cert(&self, s: Scope, c: &CertRow) -> bool {
        self.grants.iter().any(|g| g.has(s) && g.allows_cert(c))
    }

    /// A single grant has the scope and allows this name.
    pub fn name_allowed(&self, s: Scope, name: &str) -> bool {
        self.grants.iter().any(|g| g.has(s) && g.name_allowed(name))
    }

    /// Some grant with the scope has no name or profile constraints, so filtering by
    /// [`Principal::allows_cert`] never removes anything.
    pub fn sees_everything(&self, s: Scope) -> bool {
        self.grants.iter().any(|g| g.has(s) && g.is_unconstrained())
    }

    /// Profiles some grant may issue.
    pub fn issuable_profiles(&self) -> Vec<Profile> {
        Profile::ALL
            .into_iter()
            .filter(|p| self.grants.iter().any(|g| g.has(Scope::Issue) && g.profile_allowed(*p)))
            .collect()
    }

    /// `(team, limits)` for each grant that may issue, unless one is unrestricted.
    pub fn issue_limits(&self) -> Vec<(String, String)> {
        if self.grants.iter().any(|g| g.has(Scope::Issue) && g.is_unconstrained() && g.max_days().is_none()) {
            return Vec::new();
        }
        self.grants
            .iter()
            .filter(|g| g.has(Scope::Issue))
            .map(|g| (g.team.as_ref().map(|t| t.1.clone()).unwrap_or_else(|| "global".into()), g.limits()))
            .collect()
    }

    /// Check a request about to be signed. Each grant with the issue scope is tried on its
    /// own; the first that allows the request wins. When the caller did not ask for a
    /// validity, that grant's `max_days` caps the default instead of refusing.
    pub fn check_request(&self, req: &mut LeafRequest, explicit_days: bool) -> ServiceResult<()> {
        let mut errors = Vec::new();
        for g in self.grants.iter().filter(|g| g.has(Scope::Issue)) {
            let mut r = req.clone();
            if !explicit_days && let Some(max) = g.max_days() {
                r.days = r.days.min(max);
            }
            match g.check_request(&r) {
                Ok(()) => {
                    *req = r;
                    return Ok(());
                }
                Err(e) => errors.push((g.team.as_ref().map(|t| t.1.clone()), e)),
            }
        }
        match errors.len() {
            0 => Err(ServiceError::forbidden(format!("{} may not issue certificates", self.who()))),
            1 => Err(errors.remove(0).1),
            _ => Err(ServiceError::forbidden(format!(
                "none of your teams allows this request: {}",
                errors
                    .iter()
                    .map(|(t, e)| format!("{}: {e}", t.as_deref().unwrap_or("global")))
                    .collect::<Vec<_>>()
                    .join("; ")
            ))),
        }
    }
}

/// The teams that own a certificate: those whose names (and profiles) all match it.
pub fn owners<'a>(teams: &'a [Team], c: &CertRow) -> Vec<&'a Team> {
    teams.iter().filter(|t| Grant::team(t, Role::Viewer).allows_cert(c)).collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use notario_core::Subject;
    use notario_core::names::parse_sans;

    pub fn spec(scopes: &[&str], profiles: Option<&[&str]>, names: Option<&[&str]>, max: Option<u32>) -> TokenSpec {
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
    }

    fn sign_spec(scopes: &[&str], keys: Option<&[&str]>) -> TokenSpec {
        TokenSpec {
            scopes: scopes.iter().map(|s| s.to_string()).collect(),
            signing_keys: keys.map(|v| v.iter().map(|s| s.to_string()).collect()),
            ..Default::default()
        }
        .validate()
        .unwrap()
    }

    #[test]
    fn signing_keys() {
        let a = team(1, "a", None, &["*.a.lan"], None);
        let b = team(2, "b", None, &["*.b.lan"], None);
        // Team admins sign with their team's keys and approve them; operators and viewers don't.
        let p = Principal::from_memberships("ada", false, &[member(&a, "admin"), member(&b, "operator")]);
        assert!(p.may_sign("rel", Some(1)) && !p.may_sign("rel", Some(2)) && !p.may_sign("rel", None));
        assert!(p.may_approve(Some(1)) && !p.may_approve(Some(2)) && !p.may_approve(None));
        let v = Principal::from_memberships("vic", false, &[member(&a, "viewer")]);
        assert!(!v.may_sign("rel", Some(1)) && !v.may_approve(Some(1)));
        // Administrators: every key, including keys without a team.
        let adm = Principal::admin("root", Kind::Web);
        assert!(adm.may_sign("x", None) && adm.may_sign("x", Some(2)) && adm.may_approve(None));

        // `*` does not include `sign`.
        let star = Principal::from_token("t", sign_spec(&["*"], None), Some(&a));
        assert!(!star.has(Scope::Sign) && !star.may_sign("rel", Some(1)));
        // A team token with `sign`: its team's keys, narrowed by its own list.
        let tt = Principal::from_token("ci", sign_spec(&["sign"], None), Some(&a));
        assert!(tt.may_sign("rel", Some(1)) && tt.may_sign("other", Some(1)) && !tt.may_sign("rel", Some(2)));
        let tl = Principal::from_token("ci", sign_spec(&["sign"], Some(&["rel"])), Some(&a));
        assert!(tl.may_sign("rel", Some(1)) && !tl.may_sign("other", Some(1)));
        // Tokens never approve.
        assert!(!tt.may_approve(Some(1)));
        // A global token signs only with the keys it lists.
        let g = Principal::from_token("g", sign_spec(&["sign"], Some(&["rel"])), None);
        assert!(g.may_sign("rel", Some(2)) && g.may_sign("rel", None) && !g.may_sign("other", None));
        let unlisted = Principal::from_token("g", sign_spec(&["sign"], None), None);
        assert!(!unlisted.may_sign("rel", None));
        assert!(sign_spec(&["sign"], None).check_signing(false).is_err());
        assert!(sign_spec(&["sign"], None).check_signing(true).is_ok());
        // Keys without the scope, or bad names, are refused.
        assert!(
            TokenSpec { scopes: vec!["read".into()], signing_keys: Some(vec!["rel".into()]), ..Default::default() }
                .validate()
                .is_err()
        );
        assert!(
            TokenSpec {
                scopes: vec!["sign".into()],
                signing_keys: Some(vec!["Bad Name".into()]),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
    }

    pub fn req(profile: Profile, cn: &str, sans: &[&str], days: u32) -> LeafRequest {
        LeafRequest {
            profile,
            subject: Subject { common_name: cn.into(), ..Default::default() },
            sans: parse_sans(sans.iter().copied()).unwrap(),
            days,
            client_auth: false,
        }
    }

    pub fn row(profile: &str, cn: &str, sans: &[&str]) -> CertRow {
        CertRow {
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
        }
    }

    fn check(p: &Principal, r: LeafRequest, explicit: bool) -> ServiceResult<u32> {
        let mut r = r;
        p.check_request(&mut r, explicit).map(|_| r.days)
    }

    /// Global tokens behave exactly as `TokenPolicy` did (ported `request_checks`).
    #[test]
    fn global_token_requests() {
        let p = Principal::from_token(
            "t",
            spec(&["issue"], Some(&["tls-server"]), Some(&["*.k8s.lan", "10.0.5.0/24"]), Some(90)),
            None,
        );
        assert!(check(&p, req(Profile::TlsServer, "a.k8s.lan", &["a.k8s.lan", "10.0.5.4"], 90), true).is_ok());
        assert!(check(&p, req(Profile::TlsServer, "a.k8s.lan", &["a.k8s.lan", "nas.lan"], 30), true).is_err());
        assert!(check(&p, req(Profile::TlsServer, "a.k8s.lan", &["a.k8s.lan"], 91), true).is_err());
        // Without an explicit validity, max_days caps the default.
        assert_eq!(check(&p, req(Profile::TlsServer, "a.k8s.lan", &["a.k8s.lan"], 397), false).unwrap(), 90);
        assert!(check(&p, req(Profile::TlsClient, "a.k8s.lan", &[], 30), true).is_err());
        assert!(check(&p, req(Profile::TlsServer, "Friendly Name", &["b.k8s.lan"], 30), true).is_ok());
        assert!(check(&p, req(Profile::TlsServer, "nas.lan", &["b.k8s.lan"], 30), true).is_err());

        let c = Principal::from_token("c", spec(&["issue"], None, Some(&["*.users.lan"]), None), None);
        assert!(check(&c, req(Profile::TlsClient, "bob.users.lan", &[], 30), true).is_ok());
        assert!(check(&c, req(Profile::CodeSigning, "Homelab Code Signing", &[], 30), true).is_err());

        let all = Principal::from_token("all", spec(&["*"], None, None, None), None);
        assert!(check(&all, req(Profile::CodeSigning, "Homelab Code Signing", &[], 1000), true).is_ok());
        assert!(all.sees_everything(Scope::Read));

        // No issue scope at all.
        let ro = Principal::from_token("ro", spec(&["read"], None, None, None), None);
        assert!(matches!(check(&ro, req(Profile::TlsServer, "a.lan", &[], 30), true), Err(ServiceError::Forbidden(_))));
        assert!(matches!(ro.require(Scope::Issue), Err(ServiceError::Forbidden(_))));
        assert_eq!(ro.deny_action(), "token.denied");
    }

    /// Ported `cert_visibility`.
    #[test]
    fn global_token_visibility() {
        let p = Principal::from_token("t", spec(&["read"], Some(&["tls-server"]), Some(&["*.k8s.lan"]), None), None);
        assert!(p.allows_cert(Scope::Read, &row("tls-server", "a.k8s.lan", &["a.k8s.lan"])));
        assert!(!p.allows_cert(Scope::Read, &row("tls-server", "a.k8s.lan", &["a.k8s.lan", "nas.lan"])));
        assert!(!p.allows_cert(Scope::Read, &row("tls-client", "a.k8s.lan", &[])));
        // Visible, but not for a scope the token lacks.
        assert!(!p.allows_cert(Scope::Revoke, &row("tls-server", "a.k8s.lan", &["a.k8s.lan"])));
        assert!(!p.sees_everything(Scope::Read));
        assert!(p.name_allowed(Scope::Read, "x.k8s.lan") && !p.name_allowed(Scope::Read, "nas.lan"));
        let all = Principal::from_token("a", spec(&["read"], None, None, None), None);
        assert!(all.allows_cert(Scope::Read, &row("code-signing", "X", &[])));
    }

    pub fn team(id: i64, name: &str, profiles: Option<&[&str]>, names: &[&str], max: Option<u32>) -> Team {
        Team {
            id,
            name: name.into(),
            description: String::new(),
            profiles: profiles.map(|p| serde_json::to_string(p).unwrap()),
            name_patterns: serde_json::to_string(names).unwrap(),
            max_days: max.map(i64::from),
            created_at: 0,
            ssh_principals: "[]".into(),
            members: 0,
        }
    }

    fn member(t: &Team, role: &str) -> Membership {
        Membership { team: t.clone(), role: role.into() }
    }

    #[test]
    fn grants_are_not_merged() {
        let a = team(1, "a", None, &["*.a.lan"], None);
        let b = team(2, "b", None, &["*.b.lan"], Some(30));
        let p = Principal::from_memberships("u", false, &[member(&a, "viewer"), member(&b, "operator")]);
        let ca = row("tls-server", "x.a.lan", &["x.a.lan"]);
        let cb = row("tls-server", "x.b.lan", &["x.b.lan"]);
        // Viewer in A + operator in B: sees both, but may only revoke B's.
        assert!(p.allows_cert(Scope::Read, &ca) && p.allows_cert(Scope::Read, &cb));
        assert!(!p.allows_cert(Scope::Revoke, &ca));
        assert!(p.allows_cert(Scope::Revoke, &cb));
        assert!(p.has(Scope::Revoke) && !p.has(Scope::Keys));
        assert!(!p.name_allowed(Scope::Issue, "y.a.lan") && p.name_allowed(Scope::Issue, "y.b.lan"));
        assert!(check(&p, req(Profile::TlsServer, "y.a.lan", &[], 30), true).is_err());
        // max_days is the issuing grant's.
        assert_eq!(check(&p, req(Profile::TlsServer, "y.b.lan", &[], 397), false).unwrap(), 30);
        assert!(check(&p, req(Profile::TlsServer, "y.b.lan", &[], 31), true).is_err());
        assert!(p.team_admin_of.is_empty() && !p.manages_team(2));
        assert!(!p.admin && !p.sees_everything(Scope::Read));
        assert_eq!(p.deny_action(), "access.denied");
    }

    #[test]
    fn spanning_and_unowned_certs() {
        let a = team(1, "a", None, &["*.a.lan"], None);
        let b = team(2, "b", None, &["*.b.lan"], None);
        let p = Principal::from_memberships("u", false, &[member(&a, "admin"), member(&b, "admin")]);
        // A certificate for names of two teams belongs to neither.
        let both = row("tls-server", "x.a.lan", &["x.a.lan", "x.b.lan"]);
        assert!(!p.allows_cert(Scope::Read, &both));
        // A request for names of two teams is refused too: no single team allows it.
        assert!(check(&p, req(Profile::TlsServer, "x.a.lan", &["x.b.lan"], 30), true).is_err());
        assert!(p.manages_team(1) && p.manages_team(2) && !p.manages_team(3));
        let teams = [a.clone(), b.clone(), team(3, "lan", None, &["*.lan"], None)];
        assert_eq!(owners(&teams, &both).iter().map(|t| t.id).collect::<Vec<_>>(), vec![3]);
        assert_eq!(owners(&teams, &row("tls-server", "x.a.lan", &["x.a.lan"])).len(), 2);
        assert!(owners(&teams[..2], &row("tls-server", "nas.home", &["nas.home"])).is_empty());
        // No memberships: nothing at all.
        let none = Principal::from_memberships("n", false, &[]);
        assert!(!none.has(Scope::Read) && !none.allows_cert(Scope::Read, &both));
        // Profiles limit the team too.
        let srv = team(4, "srv", Some(&["tls-server"]), &["*.a.lan"], None);
        let q = Principal::from_memberships("q", false, &[member(&srv, "operator")]);
        assert!(check(&q, req(Profile::TlsClient, "u.a.lan", &[], 30), true).is_err());
        assert!(!q.allows_cert(Scope::Read, &row("tls-client", "u.a.lan", &[])));
        // An unknown role grants nothing.
        assert!(Principal::from_memberships("r", false, &[member(&a, "owner")]).grants.is_empty());
    }

    #[test]
    fn team_tokens_are_layered() {
        let mut t = team(1, "payments", Some(&["tls-server"]), &["*.payments.lan"], Some(90));
        // A token with no own limits inherits the team's.
        let p = Principal::from_token("ci", spec(&["read", "issue"], None, None, None), Some(&t));
        assert!(check(&p, req(Profile::TlsServer, "a.payments.lan", &[], 30), true).is_ok());
        assert!(check(&p, req(Profile::TlsServer, "nas.lan", &[], 30), true).is_err());
        assert!(check(&p, req(Profile::CodeSigning, "a.payments.lan", &[], 30), true).is_err());
        assert_eq!(check(&p, req(Profile::TlsServer, "a.payments.lan", &[], 397), false).unwrap(), 90);
        // The token's own limits narrow further.
        let q = Principal::from_token("ci", spec(&["issue"], None, Some(&["*.ci.payments.lan"]), Some(30)), Some(&t));
        assert!(check(&q, req(Profile::TlsServer, "a.payments.lan", &[], 10), true).is_err());
        assert_eq!(check(&q, req(Profile::TlsServer, "x.ci.payments.lan", &[], 397), false).unwrap(), 30);
        assert!(!q.has(Scope::Read));
        // Narrowing the team narrows the token.
        t.name_patterns = serde_json::to_string(&["*.other.lan"]).unwrap();
        let p = Principal::from_token("ci", spec(&["read", "issue"], None, Some(&["*.payments.lan"]), None), Some(&t));
        assert!(check(&p, req(Profile::TlsServer, "a.payments.lan", &[], 30), true).is_err());
        assert!(!p.allows_cert(Scope::Read, &row("tls-server", "a.payments.lan", &["a.payments.lan"])));
    }

    #[test]
    fn acme_accounts() {
        let t = team(1, "payments", None, &["*.payments.lan", "10.20.0.0/16"], Some(30));
        let p = Principal::from_acme(7, &t);
        assert!(p.name_allowed(Scope::Issue, "x.payments.lan") && p.name_allowed(Scope::Issue, "*.payments.lan"));
        assert!(p.name_allowed(Scope::Issue, "10.20.1.1") && !p.name_allowed(Scope::Issue, "nas.lan"));
        assert_eq!(p.issue_max_days(), Some(30));
        assert_eq!(p.deny_action(), "access.denied");
        assert_eq!(Principal::from_acme(7, &team(2, "x", None, &["*.x.lan"], None)).issue_max_days(), None);
    }

    #[test]
    fn ssh_scopes() {
        let t = team(1, "payments", None, &["*.payments.lan"], None);
        let p = Principal::from_memberships("u", false, &[member(&t, "viewer")]);
        assert!(p.has(Scope::SshUser) && !p.has(Scope::SshHost));
        let p = Principal::from_memberships("u", false, &[member(&t, "operator")]);
        assert!(p.name_allowed(Scope::SshHost, "h.payments.lan") && !p.name_allowed(Scope::SshHost, "nas.lan"));
        // `*` tokens get no SSH scopes; ssh-host must be named, and the team still limits names.
        let star = Principal::from_token("all", spec(&["*"], None, None, None), None);
        assert!(!star.has(Scope::SshHost) && !star.has(Scope::SshUser));
        let host = Principal::from_token("h", spec(&["ssh-host"], None, None, None), Some(&t));
        assert!(host.name_allowed(Scope::SshHost, "h.payments.lan") && !host.name_allowed(Scope::SshHost, "nas.lan"));
        assert!(!host.has(Scope::Read) && !host.has(Scope::SshUser));
        let team_star = Principal::from_token("ci", spec(&["*"], None, None, None), Some(&t));
        assert!(!team_star.has(Scope::SshHost));
        assert!(Principal::admin("root", Kind::Web).has(Scope::SshHost));
    }

    #[test]
    fn admin_allows_everything() {
        let a = Principal::admin("root", Kind::Web);
        assert!(Scope::ALL.iter().all(|s| a.has(*s)));
        assert!(a.allows_cert(Scope::Keys, &row("code-signing", "X", &[])));
        assert_eq!(check(&a, req(Profile::CodeSigning, "X", &[], 1000), true).unwrap(), 1000);
        assert_eq!(a.deny_action(), "access.denied");
    }
}
