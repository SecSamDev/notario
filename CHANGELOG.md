# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Two-factor login (TOTP, RFC 6238) for local accounts. Set it up in Settings with any
  authenticator app (QR code or key); 10 one-time recovery codes are shown once. Logins with a
  password then ask for a code (5 minutes, 5 tries, codes accepted once). Turn it off in
  Settings, or reset it for a user on the Users page or with `notario-server user reset-mfa`.
  Single sign-on logins are not affected.
- `[auth] require_mfa_for_admins`: administrators who log in with a password alone get no
  administrator rights until they set up two-factor login.
- Audit events `mfa.enroll`, `mfa.disable`, `mfa.reset`, `mfa.recovery_regenerate`,
  `mfa.recovery_used`; `auth.login` records the second factor used.

## [0.4.0] - 2026-12-02

### Added

- The intermediate key can live on a PKCS#11 token (YubiKey, TPM, HSM, SoftHSM2) instead of
  `intermediate.key`. `init --pkcs11-module … --pkcs11-token …` generates it on the token as
  non-extractable, and `[keys.intermediate]` in `config.toml` selects it. The PIN comes from
  `pin_file`, `NOTARIO_PKCS11_PIN`, `NOTARIO_PKCS11_PIN_FILE` or the systemd credential
  `notario-pkcs11-pin`. Built in by default (cargo feature `pkcs11`).
- `init --key-type` chooses the intermediate key type (default `ecdsa-p384`).
- `status` shows where the intermediate key lives; `backup` warns that a token key is not in
  the backup.
- Prometheus metrics on a separate listener (`[metrics]`, off by default, optional bearer
  token). They cover certificates by state and expiry, CRL freshness, CA expiry, endpoint
  scan results, issuance, signing latency and errors, audit events, ACME errors and HTTP
  responses. The README has example alert rules.
- Audit log forwarding to a SIEM (`[audit.forward]`, off by default): every event, CLI
  ones included, goes out as RFC 5424 syslog over TLS (RFC 5425) with a flat ECS JSON body.
  `ca_file` trusts the receiver's CA; client certificates are optional. The audit table is
  the outbox, so nothing is lost while the SIEM is down. `notario-server audit forward-cursor`
  shows what is waiting or replays events; metrics show lag and errors.

### Changed

- Certificates and CRLs are signed off the async workers, so a slow token doesn't stall
  requests.
- An `[audit]` section in `config.toml` no longer has to set `retention_days`.

## [0.3.0] - 2026-12-02

### Added

- Single sign-on (OpenID Connect) for the web UI (`[oidc]` in `config.toml`): authorization code
  with PKCE, state, nonce and a browser-binding cookie; RS256 id_tokens checked with ring.
  Accounts are created at first login and matched on the provider's `sub`; `admin_group`
  sets the administrator flag at every login; local passwords stay for break-glass, and
  `password_login = false` hides the form.
- `notario-server user link-oidc <name> <sub>` and `user unlink-oidc <name>`; `user list` and
  the Users page show linked accounts.
- `auth.login` audit events record the login `method` (`password` or `oidc`).

## [0.2.1]

Released before this changelog was started; see the git history.
