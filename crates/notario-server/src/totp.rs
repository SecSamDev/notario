//! Time-based one-time passwords (RFC 6238, HMAC-SHA1, 6 digits, 30 s) and recovery codes for
//! two-factor login of local accounts. Pure functions; storage and the login flow are in
//! `db.rs` and `web/mfa.rs`.

use crate::crypto::{ct_eq, random_bytes};
use aws_lc_rs::hmac;
use data_encoding::BASE32_NOPAD;

pub const STEP_SECS: i64 = 30;
pub const RECOVERY_CODES: usize = 10;

/// A new 160-bit secret (the size RFC 4226 recommends for HMAC-SHA1).
pub fn new_secret() -> [u8; 20] {
    random_bytes::<20>()
}

/// The secret as authenticator apps expect it when typed in by hand.
pub fn secret_base32(secret: &[u8]) -> String {
    BASE32_NOPAD.encode(secret)
}

/// The 6-digit code for time step `step` (RFC 4226 dynamic truncation).
pub fn code_at(secret: &[u8], step: i64) -> u32 {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let mac = hmac::sign(&key, &(step as u64).to_be_bytes());
    let h = mac.as_ref();
    let off = (h[h.len() - 1] & 0x0f) as usize;
    let bin = u32::from_be_bytes([h[off] & 0x7f, h[off + 1], h[off + 2], h[off + 3]]);
    bin % 1_000_000
}

/// The time step of unix time `now`.
pub fn step_of(now: i64) -> i64 {
    now.div_euclid(STEP_SECS)
}

/// Check a typed code against the steps around `now` (one step of clock drift either way).
/// Steps at or before `last_step` were used already and are refused. Returns the step that
/// matched, which the caller stores as the new `last_step`.
pub fn verify(secret: &[u8], input: &str, now: i64, last_step: i64) -> Option<i64> {
    let code: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let cur = step_of(now);
    let mut found = None;
    // Check every candidate (no early exit), so timing doesn't tell which step matched.
    for step in cur - 1..=cur + 1 {
        let ok = ct_eq(&format!("{:06}", code_at(secret, step)), &code);
        if ok && step > last_step && found.is_none() {
            found = Some(step);
        }
    }
    found
}

/// Does the input look like a 6-digit code (as opposed to a recovery code)?
pub fn looks_like_code(input: &str) -> bool {
    let d: Vec<char> = input.chars().filter(|c| !c.is_whitespace()).collect();
    d.len() == 6 && d.iter().all(|c| c.is_ascii_digit())
}

fn pct(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The `otpauth://` URI that authenticator apps read from the QR code.
pub fn otpauth_uri(issuer: &str, account: &str, secret: &[u8]) -> String {
    format!(
        "otpauth://totp/{}:{}?secret={}&issuer={}&algorithm=SHA1&digits=6&period={STEP_SECS}",
        pct(issuer),
        pct(account),
        secret_base32(secret),
        pct(issuer)
    )
}

/// The URI as an inline SVG QR code (no XML declaration, ready to embed in HTML).
pub fn qr_svg(uri: &str) -> anyhow::Result<String> {
    use qrcode::render::svg;
    let code = qrcode::QrCode::with_error_correction_level(uri.as_bytes(), qrcode::EcLevel::M)
        .map_err(|e| anyhow::anyhow!("QR code: {e}"))?;
    let svg = code
        .render::<svg::Color>()
        .min_dimensions(200, 200)
        .dark_color(svg::Color("#000000"))
        .light_color(svg::Color("#ffffff"))
        .build();
    Ok(match svg.find("<svg") {
        Some(i) => svg[i..].to_string(),
        None => svg,
    })
}

/// Ten one-time recovery codes, `xxxxx-xxxxx` (50 random bits each).
pub fn new_recovery_codes() -> Vec<String> {
    (0..RECOVERY_CODES)
        .map(|_| {
            let s = BASE32_NOPAD.encode(&random_bytes::<7>()).to_lowercase();
            format!("{}-{}", &s[..5], &s[5..10])
        })
        .collect()
}

/// A recovery code as stored (hashed): lower case, without dashes and spaces. `None` for
/// input that can't be one.
pub fn normalize_recovery(input: &str) -> Option<String> {
    if input.len() > 32 {
        return None;
    }
    let s: String = input.chars().filter(|c| *c != '-' && !c.is_whitespace()).collect::<String>().to_lowercase();
    (s.len() == 10 && s.bytes().all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))).then_some(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 appendix B, SHA-1 (8-digit values; the low 6 digits are the 6-digit codes).
    const RFC_SECRET: &[u8] = b"12345678901234567890";
    const VECTORS: [(i64, u32); 6] = [
        (59, 94287082),
        (1111111109, 7081804),
        (1111111111, 14050471),
        (1234567890, 89005924),
        (2000000000, 69279037),
        (20000000000, 65353130),
    ];

    #[test]
    fn rfc6238_vectors() {
        for (t, want) in VECTORS {
            assert_eq!(code_at(RFC_SECRET, step_of(t)), want % 1_000_000, "T={t}");
        }
    }

    #[test]
    fn window_and_replay() {
        let now = 1_700_000_000;
        let cur = step_of(now);
        let code = |s| format!("{:06}", code_at(RFC_SECRET, s));
        assert_eq!(verify(RFC_SECRET, &code(cur), now, 0), Some(cur));
        assert_eq!(verify(RFC_SECRET, &code(cur - 1), now, 0), Some(cur - 1));
        assert_eq!(verify(RFC_SECRET, &code(cur + 1), now, 0), Some(cur + 1));
        assert_eq!(verify(RFC_SECRET, &code(cur - 2), now, 0), None);
        assert_eq!(verify(RFC_SECRET, &code(cur + 2), now, 0), None);
        // Already used: refused.
        assert_eq!(verify(RFC_SECRET, &code(cur), now, cur), None);
        assert_eq!(verify(RFC_SECRET, &code(cur - 1), now, cur - 1), None);
        // Spaces are fine ("123 456").
        let c = code(cur);
        assert_eq!(verify(RFC_SECRET, &format!("{} {}", &c[..3], &c[3..]), now, 0), Some(cur));
    }

    #[test]
    fn bad_input() {
        let now = 1_700_000_000;
        for bad in ["", "12345", "1234567", "abcdef", "12345a", "١٢٣٤٥٦", "-12345", &"9".repeat(10_000)] {
            assert_eq!(verify(RFC_SECRET, bad, now, 0), None, "{bad:.20}");
        }
        assert!(looks_like_code("123 456"));
        assert!(!looks_like_code("abcde-fghij"));
    }

    #[test]
    fn uri_and_qr() {
        let u = otpauth_uri("Notario (ca.lan)", "alice@x", RFC_SECRET);
        assert_eq!(
            u,
            "otpauth://totp/Notario%20%28ca.lan%29:alice%40x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\
             &issuer=Notario%20%28ca.lan%29&algorithm=SHA1&digits=6&period=30"
        );
        let svg = qr_svg(&u).unwrap();
        assert!(svg.starts_with("<svg") && svg.trim_end().ends_with("</svg>"), "{svg:.80}");
    }

    #[test]
    fn recovery_codes() {
        let codes = new_recovery_codes();
        assert_eq!(codes.len(), RECOVERY_CODES);
        for c in &codes {
            assert_eq!(c.len(), 11);
            let n = normalize_recovery(c).unwrap();
            assert_eq!(normalize_recovery(&c.to_uppercase()), Some(n.clone()));
            assert_eq!(normalize_recovery(&format!(" {} ", n)), Some(n));
        }
        assert_ne!(codes[0], codes[1]);
        assert_eq!(normalize_recovery("abcde-fghi"), None);
        assert_eq!(normalize_recovery("abcde-fghi1"), None);
        assert_eq!(normalize_recovery(&"a".repeat(40)), None);
    }
}
