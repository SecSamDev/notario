//! Command-line login approved in the browser: a device authorization flow in the style of
//! RFC 8628, hosted by Notario itself so it works with every login method the web UI has
//! (password, TOTP, single sign-on).
//!
//! 1. `notario login --web` asks for a code pair (`POST /api/v1/device`).
//! 2. The user opens `/device`, logs in, enters the short user code and approves.
//! 3. The CLI polls `POST /api/v1/device/token` with the long device code and gets a
//!    command-line session token once (db `sessions.kind = 'cli'`).
//!
//! Pending codes live in memory for ten minutes: a restart only means running the login
//! again.

use crate::crypto::{random_token, sha256_hex};
use rand::Rng;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How long a code pair waits for approval.
pub const CODE_TTL: Duration = Duration::from_secs(600);
/// Seconds between polls the client must keep; `slow_down` adds this much.
pub const INTERVAL: u64 = 5;
/// Pending code pairs one address may have.
const MAX_PER_IP: usize = 5;
/// Pending code pairs in total.
const MAX_PENDING: usize = 1000;
/// Wrong user codes a web user may enter in a row before a pause.
const MAX_WRONG: u32 = 10;
const LOCKOUT: Duration = Duration::from_secs(900);
/// RFC 8628 §6.1: consonants only (no vowels, so no words; no look-alike letters).
const ALPHABET: &[u8] = b"BCDFGHJKLMNPQRSTVWXZ";
const USER_CODE_LEN: usize = 8;
/// Longest client name kept (it is shown on the approval page).
pub const MAX_CLIENT: usize = 64;

/// What the CLI asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// Host name the client reported; not verified.
    pub client: String,
    /// The address that asked.
    pub ip: Option<IpAddr>,
    /// Session lifetime, already capped by `auth.cli_session_hours`.
    pub hours: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum State {
    Pending,
    Approved { user_id: i64, auth: String },
    Denied,
}

struct Entry {
    device_hash: String,
    req: Request,
    created: Instant,
    last_poll: Option<Instant>,
    interval: u64,
    state: State,
}

/// A new code pair, as returned to the CLI.
#[derive(Debug)]
pub struct Started {
    pub device_code: String,
    /// `XXXX-XXXX`.
    pub user_code: String,
}

/// A pending request, as shown on the approval page.
#[derive(Debug, Clone)]
pub struct Info {
    /// `XXXX-XXXX`.
    pub user_code: String,
    pub req: Request,
    pub expires_in: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// Too many pending requests (from this address or in total).
    Busy,
    /// Too many wrong codes; seconds to wait.
    Locked(u64),
    /// No pending request has this code (wrong, expired or already decided).
    Unknown,
}

/// What a poll finds.
#[derive(Debug, PartialEq, Eq)]
pub enum Poll {
    Pending,
    SlowDown,
    Denied,
    Expired,
    Approved { user_id: i64, auth: String, req: Request },
}

#[derive(Default)]
struct Inner {
    /// Keyed by the normalised user code (8 letters, no dash).
    pending: HashMap<String, Entry>,
    /// Wrong codes per web user: (count, last).
    wrong: HashMap<i64, (u32, Instant)>,
}

#[derive(Default)]
pub struct DeviceFlows {
    inner: Mutex<Inner>,
}

/// `abcd efgh`, `ABCD-EFGH`, `abcdefgh` → `ABCDEFGH`; None unless 8 letters of the alphabet.
pub fn normalize(code: &str) -> Option<String> {
    if code.len() > 32 {
        return None;
    }
    let c: String = code.chars().filter(|c| !c.is_whitespace() && *c != '-').map(|c| c.to_ascii_uppercase()).collect();
    (c.len() == USER_CODE_LEN && c.bytes().all(|b| ALPHABET.contains(&b))).then_some(c)
}

/// `ABCDEFGH` → `ABCD-EFGH`.
pub fn display(code: &str) -> String {
    let (a, b) = code.split_at(code.len() / 2);
    format!("{a}-{b}")
}

fn new_user_code() -> String {
    let mut rng = rand::rngs::OsRng;
    (0..USER_CODE_LEN).map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char).collect()
}

impl DeviceFlows {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn sweep(m: &mut Inner) {
        m.pending.retain(|_, e| e.created.elapsed() < CODE_TTL);
        m.wrong.retain(|_, (_, at)| at.elapsed() < LOCKOUT);
    }

    /// A new code pair for the CLI.
    pub fn start(&self, req: Request) -> Result<Started, Refused> {
        let mut m = self.lock();
        Self::sweep(&mut m);
        if m.pending.len() >= MAX_PENDING
            || (req.ip.is_some() && m.pending.values().filter(|e| e.req.ip == req.ip).count() >= MAX_PER_IP)
        {
            return Err(Refused::Busy);
        }
        let user_code = loop {
            let c = new_user_code();
            if !m.pending.contains_key(&c) {
                break c;
            }
        };
        let device_code = random_token(32);
        m.pending.insert(
            user_code.clone(),
            Entry {
                device_hash: sha256_hex(device_code.as_bytes()),
                req,
                created: Instant::now(),
                last_poll: None,
                interval: INTERVAL,
                state: State::Pending,
            },
        );
        Ok(Started { device_code, user_code: display(&user_code) })
    }

    fn locked(m: &Inner, user_id: i64) -> Option<u64> {
        match m.wrong.get(&user_id) {
            Some((n, at)) if *n >= MAX_WRONG => Some(LOCKOUT.saturating_sub(at.elapsed()).as_secs().max(1)),
            _ => None,
        }
    }

    fn wrong(m: &mut Inner, user_id: i64) {
        let e = m.wrong.entry(user_id).or_insert((0, Instant::now()));
        e.0 += 1;
        e.1 = Instant::now();
    }

    /// The pending request a web user typed the code of. Wrong codes count towards a pause.
    pub fn lookup(&self, user_id: i64, code: &str) -> Result<Info, Refused> {
        let mut m = self.lock();
        Self::sweep(&mut m);
        if let Some(wait) = Self::locked(&m, user_id) {
            return Err(Refused::Locked(wait));
        }
        let found = normalize(code).and_then(|c| {
            let e = m.pending.get(&c).filter(|e| e.state == State::Pending)?;
            Some(Info {
                user_code: display(&c),
                req: e.req.clone(),
                expires_in: CODE_TTL.saturating_sub(e.created.elapsed()).as_secs(),
            })
        });
        match found {
            Some(i) => {
                m.wrong.remove(&user_id);
                Ok(i)
            }
            None => {
                Self::wrong(&mut m, user_id);
                Err(Refused::Unknown)
            }
        }
    }

    /// Approve (`Some(auth)`: how the approving web session was opened) or deny a pending
    /// request. Returns what was decided on.
    pub fn decide(&self, user_id: i64, code: &str, approve: Option<&str>) -> Result<Info, Refused> {
        let mut m = self.lock();
        Self::sweep(&mut m);
        if let Some(wait) = Self::locked(&m, user_id) {
            return Err(Refused::Locked(wait));
        }
        let Some(c) = normalize(code) else {
            Self::wrong(&mut m, user_id);
            return Err(Refused::Unknown);
        };
        let Some(e) = m.pending.get_mut(&c).filter(|e| e.state == State::Pending) else {
            Self::wrong(&mut m, user_id);
            return Err(Refused::Unknown);
        };
        e.state = match approve {
            Some(auth) => State::Approved { user_id, auth: auth.to_string() },
            None => State::Denied,
        };
        Ok(Info {
            user_code: display(&c),
            req: e.req.clone(),
            expires_in: CODE_TTL.saturating_sub(e.created.elapsed()).as_secs(),
        })
    }

    /// The CLI polls with its device code. An approval is handed out once.
    pub fn poll(&self, device_code: &str) -> Poll {
        if device_code.len() > 128 {
            return Poll::Expired;
        }
        let hash = sha256_hex(device_code.as_bytes());
        let mut m = self.lock();
        Self::sweep(&mut m);
        let Some(key) = m.pending.iter().find(|(_, e)| e.device_hash == hash).map(|(k, _)| k.clone()) else {
            return Poll::Expired;
        };
        let e = m.pending.get_mut(&key).expect("found above");
        match e.state.clone() {
            State::Pending => {
                let now = Instant::now();
                let early = e.last_poll.is_some_and(|t| now.duration_since(t) < Duration::from_secs(e.interval));
                e.last_poll = Some(now);
                if early {
                    e.interval += INTERVAL;
                    Poll::SlowDown
                } else {
                    Poll::Pending
                }
            }
            State::Denied => {
                m.pending.remove(&key);
                Poll::Denied
            }
            State::Approved { user_id, auth } => {
                let req = e.req.clone();
                m.pending.remove(&key);
                Poll::Approved { user_id, auth, req }
            }
        }
    }

    #[cfg(test)]
    fn age(&self, by: Duration) {
        let mut m = self.lock();
        for e in m.pending.values_mut() {
            e.created -= by;
            if let Some(t) = e.last_poll.as_mut() {
                *t -= by;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(ip: &str) -> Request {
        Request { client: "laptop".into(), ip: Some(ip.parse().unwrap()), hours: 12 }
    }

    #[test]
    fn codes() {
        assert_eq!(normalize("bcdf-ghjk").as_deref(), Some("BCDFGHJK"));
        assert_eq!(normalize(" BCDF GHJK ").as_deref(), Some("BCDFGHJK"));
        assert_eq!(normalize("BCDFGHJ"), None);
        assert_eq!(normalize("BCDFGHJA"), None, "vowels are not in the alphabet");
        assert_eq!(normalize("BCDFGHJK1"), None);
        assert_eq!(normalize(&"B".repeat(100)), None);
        assert_eq!(display("BCDFGHJK"), "BCDF-GHJK");
        let c = new_user_code();
        assert_eq!(normalize(&display(&c)), Some(c));
    }

    #[test]
    fn approve_once() {
        let f = DeviceFlows::default();
        let s = f.start(req("10.0.0.1")).unwrap();
        assert_eq!(f.poll(&s.device_code), Poll::Pending);
        // Polling again at once: slow down, and the interval grows.
        assert_eq!(f.poll(&s.device_code), Poll::SlowDown);
        let info = f.lookup(7, &s.user_code.to_lowercase()).unwrap();
        assert_eq!((info.req.client.as_str(), info.req.hours), ("laptop", 12));
        f.decide(7, &s.user_code, Some("totp")).unwrap();
        // Decided: can't be looked up or decided again.
        assert_eq!(f.lookup(8, &s.user_code).unwrap_err(), Refused::Unknown);
        assert_eq!(f.decide(7, &s.user_code, None).unwrap_err(), Refused::Unknown);
        match f.poll(&s.device_code) {
            Poll::Approved { user_id: 7, auth, req } => {
                assert_eq!(auth, "totp");
                assert_eq!(req.ip, Some("10.0.0.1".parse().unwrap()));
            }
            p => panic!("{p:?}"),
        }
        // The token comes out once.
        assert_eq!(f.poll(&s.device_code), Poll::Expired);
        assert_eq!(f.poll("nonsense"), Poll::Expired);
        assert_eq!(f.poll(&"x".repeat(1000)), Poll::Expired);
    }

    #[test]
    fn deny_and_expiry() {
        let f = DeviceFlows::default();
        let s = f.start(req("10.0.0.1")).unwrap();
        f.decide(1, &s.user_code, None).unwrap();
        assert_eq!(f.poll(&s.device_code), Poll::Denied);
        assert_eq!(f.poll(&s.device_code), Poll::Expired);
        let s = f.start(req("10.0.0.1")).unwrap();
        f.age(CODE_TTL);
        assert_eq!(f.lookup(1, &s.user_code).unwrap_err(), Refused::Unknown);
        assert_eq!(f.poll(&s.device_code), Poll::Expired);
    }

    #[test]
    fn slow_down_is_per_interval() {
        let f = DeviceFlows::default();
        let s = f.start(req("10.0.0.1")).unwrap();
        assert_eq!(f.poll(&s.device_code), Poll::Pending);
        f.age(Duration::from_secs(INTERVAL));
        assert_eq!(f.poll(&s.device_code), Poll::Pending);
        assert_eq!(f.poll(&s.device_code), Poll::SlowDown);
        // Now 10 s are needed; another early poll makes it 15.
        f.age(Duration::from_secs(INTERVAL));
        assert_eq!(f.poll(&s.device_code), Poll::SlowDown);
        f.age(Duration::from_secs(2 * INTERVAL + 1));
        assert_eq!(f.poll(&s.device_code), Poll::SlowDown);
        f.age(Duration::from_secs(4 * INTERVAL));
        assert_eq!(f.poll(&s.device_code), Poll::Pending);
    }

    #[test]
    fn limits() {
        let f = DeviceFlows::default();
        for _ in 0..MAX_PER_IP {
            f.start(req("10.0.0.1")).unwrap();
        }
        assert_eq!(f.start(req("10.0.0.1")).unwrap_err(), Refused::Busy);
        f.start(req("10.0.0.2")).unwrap();
        // Wrong codes lock the web user out for a while; a right one resets the count.
        let s = f.start(req("10.0.0.3")).unwrap();
        for _ in 0..MAX_WRONG - 1 {
            assert_eq!(f.lookup(5, "BBBB-BBBB").unwrap_err(), Refused::Unknown);
        }
        f.lookup(5, &s.user_code).unwrap();
        for _ in 0..MAX_WRONG {
            assert_eq!(f.lookup(5, "not a code").unwrap_err(), Refused::Unknown);
        }
        assert!(matches!(f.lookup(5, &s.user_code), Err(Refused::Locked(_))));
        assert!(matches!(f.decide(5, &s.user_code, Some("password")), Err(Refused::Locked(_))));
        // Other users are not affected.
        f.lookup(6, &s.user_code).unwrap();
    }
}
