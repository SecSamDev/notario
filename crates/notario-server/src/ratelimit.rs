//! Login rate limiting: in-memory token buckets per client IP and per user name.
//!
//! Only failed logins spend tokens, so a user who types the password right is never slowed
//! down. A success refills that user's bucket. State is lost on restart, which is fine: the
//! goal is to make online guessing slow, not to keep a record (the audit log does that).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Instant;

/// Burst size and refill period (seconds per token).
const PER_IP: (f64, f64) = (20.0, 15.0);
const PER_USER: (f64, f64) = (10.0, 60.0);
const MAX_ENTRIES: usize = 10_000;

#[derive(Default)]
pub struct LoginLimiter {
    buckets: Mutex<HashMap<String, (f64, Instant)>>,
}

fn keys(ip: Option<IpAddr>, user: &str) -> [(String, (f64, f64)); 2] {
    let ip = ip.map(|i| i.to_string()).unwrap_or_else(|| "-".into());
    [(format!("ip:{ip}"), PER_IP), (format!("user:{}", user.to_lowercase()), PER_USER)]
}

fn level(entry: Option<&(f64, Instant)>, (cap, period): (f64, f64), now: Instant) -> f64 {
    match entry {
        None => cap,
        Some((tokens, at)) => (tokens + now.duration_since(*at).as_secs_f64() / period).min(cap),
    }
}

impl LoginLimiter {
    /// `Err(seconds)` when this IP or user name has to wait before the next attempt.
    pub fn check(&self, ip: Option<IpAddr>, user: &str) -> Result<(), u64> {
        self.check_at(ip, user, Instant::now())
    }

    fn check_at(&self, ip: Option<IpAddr>, user: &str, now: Instant) -> Result<(), u64> {
        let b = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let wait = keys(ip, user)
            .iter()
            .map(|(k, rate)| {
                let t = level(b.get(k), *rate, now);
                if t >= 1.0 { 0.0 } else { (1.0 - t) * rate.1 }
            })
            .fold(0.0, f64::max);
        if wait > 0.0 { Err(wait.ceil() as u64) } else { Ok(()) }
    }

    pub fn failed(&self, ip: Option<IpAddr>, user: &str) {
        self.failed_at(ip, user, Instant::now())
    }

    fn failed_at(&self, ip: Option<IpAddr>, user: &str, now: Instant) {
        let mut b = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if b.len() > MAX_ENTRIES {
            // Forget buckets that have refilled completely.
            b.retain(|k, v| {
                let rate = if k.starts_with("ip:") { PER_IP } else { PER_USER };
                level(Some(v), rate, now) < rate.0
            });
        }
        for (k, rate) in keys(ip, user) {
            let t = level(b.get(&k), rate, now);
            b.insert(k, ((t - 1.0).max(0.0), now));
        }
    }

    pub fn succeeded(&self, user: &str) {
        self.buckets.lock().unwrap_or_else(|e| e.into_inner()).remove(&format!("user:{}", user.to_lowercase()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn buckets() {
        let l = LoginLimiter::default();
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let t0 = Instant::now();
        for _ in 0..10 {
            assert!(l.check_at(Some(ip), "Alice", t0).is_ok());
            l.failed_at(Some(ip), "alice", t0);
        }
        // The user bucket is empty (names are case-insensitive): about a minute to wait.
        let wait = l.check_at(Some(ip), "alice", t0).unwrap_err();
        assert!((59..=60).contains(&wait), "{wait}");
        // Another user from the same IP still has IP tokens left.
        assert!(l.check_at(Some(ip), "bob", t0).is_ok());
        // One token comes back after a minute.
        assert!(l.check_at(Some(ip), "alice", t0 + Duration::from_secs(61)).is_ok());
        // A success clears the user's bucket.
        l.succeeded("ALICE");
        assert!(l.check_at(Some(ip), "alice", t0).is_ok());
        // The IP bucket empties after 20 failures, whatever the names.
        for i in 0..10 {
            l.failed_at(Some(ip), &format!("u{i}"), t0);
        }
        assert!(l.check_at(Some(ip), "carol", t0).is_err());
        assert!(l.check_at(Some("10.0.0.2".parse().unwrap()), "carol", t0).is_ok());
    }
}
