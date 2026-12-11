# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.8.0] - 2026-12-11

### Added

- Revocation for `key-compromise` takes an optional compromise time (`compromised_at` in the
  API, `notario revoke --compromised-at`, a field on the certificate page). It is shown on the
  certificate and written to the CRL entry as the invalidity date.

- An OCSP responder (RFC 6960) at `POST /ocsp` and `GET /ocsp/{base64}`, plain HTTP and HTTPS.
  `notario-server ocsp init` creates its key (ECDSA P-256 by default; sealed in `ocsp.key`, or on
  the intermediate's PKCS#11 token as `[keys.ocsp]`) and a delegated certificate from the
  intermediate (EKU OCSPSigning, `id-pkix-ocsp-nocheck`, profile `ocsp-signing`, served at
  `/ca/ocsp.crt`). After a restart, new certificates name it in their AIA (`[ocsp] aia`).
  - Answers are `good`, `revoked` (time and reason) or `unknown`, valid for
    `[ocsp] validity_hours` (4). Nonces are echoed; answers without one are cached, and a
    revocation clears the cache.
  - Requests are bounded (4 KiB, 10 certificates, strict DER); there is a `cargo fuzz` target
    `ocsp_request`. Metrics: `notario_ocsp_responses_total{status}`, and `op="ocsp"` in the
    signing histogram.
  - `status`, `backup`, `/api/v1/ca` (`urls.ocsp`) and the expiry warnings know about it. See
    `docs/revocation.md`.
- An inventory of certificates from other CAs, so their expiry is tracked too: whatever the
  scanner finds as `foreign` (with the endpoints that served it), plus certificates imported on
  the new **Certificates from other CAs** page (`/external`, linked from Endpoints), with
  `POST /api/v1/external` or with `notario external import`. Each goes to the teams whose names
  cover it (or the administrators) in the daily digest, in its own section (`external[]` in JSON
  webhooks), until muted. Also `GET /api/v1/external[/{sha256}]`, mute and delete, `notario
  external list`, audit `external.discover|import|mute|unmute|delete`, and the gauge
  `notario_external_certificates_expiring{days}`. Migration `0019_external_certs`.
- A tamper-evident audit log. Each event's `hash` chains it to the one before, so changing,
  inserting or deleting events breaks the chain. Every hour a checkpoint of the newest event is
  timestamped by the server's own TSA and logged as `audit.checkpoint`, and forwarded events
  carry `notario.hash`, so the SIEM keeps copies the database can't rewrite.
  `notario-server audit verify` checks the chain and the checkpoints (the server does it daily;
  the result is on the Audit page and in `notario_audit_chain_ok`), and `audit checkpoint` makes
  one now. Retention keeps the chain verifiable. Events from before 0.8 are added to the chain at
  the first start (migration `0020_audit_chain`).
- The endpoint scanner records whether each endpoint staples an OCSP response (`ocsp_stapled` in
  the API, an **OCSP stapled** badge on the Endpoints page; migration `0018_endpoint_ocsp`).

### Changed

- Audit retention deletes from the front of the log: the oldest events up to the first one still
  within `retention_days`. An event dated earlier in the middle (a skewed clock) now waits until
  the events before it go too.
- The intermediate's CRL has a critical Issuing Distribution Point with `onlyContainsUserCerts`.
  It names this server's CRL URL, plus every other CRL distribution point of a certificate that
  hasn't expired (up to 8), so certificates issued under an earlier host name still match it.

### Security

- lettre 0.11.26 (from 0.11.24) for RUSTSEC-2026-0665 to 0669, including SMTP command
  injection through line breaks and header injection in custom header names.

## [0.7.0] - 2026-12-08

### Added

- An RFC 3161 timestamp authority at `POST /tsa` (`application/timestamp-query`) on HTTP and
  HTTPS, for `signtool /tr`, `osslsigncode -ts` and `openssl ts`. Checked with signtool on
  Windows 11 for EXEs and PowerShell scripts, with RSA and ECDSA TSA keys. Windows PowerShell's
  `-TimestampServer` sends the older Authenticode request instead, and gets HTTP 415. It accepts SHA-256, SHA-384 and SHA-512 imprints, echoes the nonce, includes
  the TSA certificate and the intermediate on `certReq`, and has 1 s accuracy. The token is a
  CMS `SignedData` with signingCertificateV2. Bad requests get a rejection with the right
  `PKIFailureInfo`. The TSA certificate is served at `/ca/tsa.crt`. See
  `docs/timestamping.md`.
- `notario-server tsa init [--key-type] [--file | --pkcs11-*] [--name] [--days] [--replace]`:
  - The key is RSA-3072 by default. It is sealed with `master.key` in `tsa.key`, or kept on the
    intermediate's PKCS#11 token as `[keys.tsa]`.
  - The certificate comes from the intermediate, with the new `timestamping` profile (the
    critical EKU `timeStamping` only). It is recorded in the certificate inventory.
  - `--replace` rotates the TSA and keeps the old files. The old certificate is not revoked.
- `[tsa]` settings `policy_oid` (default `1.3.6.1.4.1.32473.1`, an example OID: set your own)
  and `max_concurrent`.
- `status` shows the TSA, `backup` includes `tsa.key` and `tsa.crt`, and the server warns daily
  when the TSA certificate has less than 180 days left.
- Metric `notario_timestamps_total{outcome}` and audit event `tsa.create`.
- The code-signing docs page (`/docs/code-signing`) uses this server's TSA when it has one.
  `osslsigncode` examples use `-ts` (RFC 3161) instead of `-t`.

- Managed code-signing keys: `notario-server signing-key create|list|show|update|retire` and a
  **Signing** page.
  - Keys are generated on the server: RSA-3072 by default, or RSA-4096, ECDSA P-256 or P-384.
    They are sealed with `master.key` and bound to their name, or generated on a PKCS#11 token.
  - Each key gets a code-signing certificate, an optional team, and a per-key approval flag
    (off by default) for the signing API that follows.
  - Retiring a key revokes its certificate (cessationOfOperation). Renewing the certificate
    keeps the key.
  - Migration `0015_signing`. Audit `signing_key.create`, `signing_key.update` and
    `signing_key.retire`.
  - See `docs/code-signing.md`.
- Certificates have an `exportable` flag (`"exportable"` in the API). Managed keys'
  certificates refuse `key.pem` and PFX downloads with 403, and their ZIP has no key.
  Existing certificates are unchanged.
- The signing API: `POST /api/v1/sign` signs a SHA-256 or SHA-384 digest (signtool's `/dg`
  output) with a managed key and returns the raw signature for `/di`. RSA keys sign either
  digest; ECDSA keys sign the one that matches their curve. The file never reaches the server.
  - Also `GET /api/v1/sign/keys`, `GET /api/v1/sign/keys/{name}/cert` (PEM, DER, or with the
    chain), `GET /api/v1/sign/{id}`, `GET /api/v1/sign/requests` and
    `POST /api/v1/sign/{id}/approve|deny`.
  - A new `sign` scope, not part of `*`. Team admins sign with their team's keys and
    administrators with every key. A token gets `sign` only when it is named, with its team's
    keys or a list (`token --signing-key`, or **Signing keys** on the tokens page; required for
    global tokens). Migration `0016_sign_requests`.
  - Keys with approval on answer 202 with a request id. An administrator or an admin of the key's
    team approves or denies the request on the key's page or through the API. Nobody decides
    their own request, nor the requests of a token they made. Undecided requests expire after an
    hour; retiring a key denies its pending ones.
  - Audit `sign.request`, `sign.approve`, `sign.deny` and `sign.issue` (with digest, file name
    and reason), and the metric `notario_signatures_total{outcome}`.
- `notario sign file --key K FILES…` signs EXEs, DLLs, MSIs and scripts on Windows with a managed
  key: signtool `/dg`, the signing API, `/di`, then an RFC 3161 timestamp from the server's TSA.
  It waits for an approval when the key needs one. `notario sign digest --key K FILE.dig…`
  signs signtool digest files on any OS. Checked on Windows 11 for EXE, PowerShell and MSI with
  RSA-3072, ECDSA P-256 and P-384 keys.
- `GET /api/v1/ca` lists the TSA's URL (`urls.tsa`, plain HTTP: signtool refuses `https://`
  timestamp URLs).

### Security

- Timestamp requests are limited to 4 KiB and strict DER, and are fully checked before anything
  is signed. The parser has a cargo-fuzz target (`tsa_request`). Only `tsa init` can issue a
  `timestamping` certificate: the API, the web UI and ACME refuse the profile.

## [0.6.0] - 2026-12-07

### Added

- Hybrid post-quantum TLS key exchange (X25519MLKEM768) everywhere Notario uses TLS: the HTTPS
  listener, the `notario` CLI, the endpoint scanner, SMTP, webhooks, OIDC and audit forwarding.
  Classical-only clients still connect.
- The endpoint scanner records each endpoint's TLS version and key-exchange group: a post-quantum
  or classical badge under **Serving** on the Endpoints page, and `tls_version`,
  `kx_group` and `post_quantum` in `GET /api/v1/endpoints`. Migration `0014_endpoint_kx`.
- `docs/post-quantum.md`: what is covered, how to turn on the hybrid key exchange in nginx,
  Apache, HAProxy, Go servers and OpenSSH, and why certificates stay ECDSA for now.

### Changed

- All cryptography uses aws-lc-rs instead of ring, which has no ML-KEM. That covers TLS
  (rustls, tokio-rustls, axum-server, reqwest, lettre), rcgen, x509-parser and Notario's own code
  (ACME JWS, TOTP, OIDC tokens, SSH certificates, PKCS#12). ring is no longer a dependency. Building from source may need cmake and NASM for the Windows
  cross-build; the Dockerfile installs both.

### Security

- serde_json 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650: deeply nested JSON could overflow the
  stack; the API and ACME parse JSON from clients).

### Fixed

- Web UI: the navigation no longer wraps "Docs" onto a second line at 1280 px for administrators.

## [0.5.0] - 2026-12-04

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
- SSH certificate authorities, part 1: a user CA and a host CA.
  - `init` creates them. They follow the intermediate: Ed25519 keys sealed with
    `master.key`, or ECDSA P-256 keys on the same PKCS#11 token. `--no-ssh` skips them.
  - `notario-server ssh init` adds them to existing installs, creating only the missing ones.
    It never replaces a CA.
  - Their public keys are served at `/ssh/user_ca.pub` and `/ssh/host_ca.pub`. `status` shows
    their fingerprints, `backup` includes the sealed key files, and the audit log records
    `ssh.ca.create`.
- SSH certificate authorities, part 2: issuing and revoking.
  - `POST /api/v1/ssh/user`: a user certificate for the caller (people only: web or
    `notario login --web` sessions). Principals are the user name plus the new team **SSH
    principals** for teams where the user is an operator or admin; 16 hours by default
    (`[ssh] user_hours`, `user_max_hours`).
  - `POST /api/v1/ssh/host`: host certificates for names one team or token allows, with the
    new `ssh-host` scope (team operators and admins; tokens only when named, never by `*`).
  - `GET /api/v1/ssh/certs`, `GET /api/v1/ssh/certs/{serial}`,
    `POST /api/v1/ssh/certs/{serial}/revoke`.
  - `/ssh/krl` (for sshd's `RevokedKeys`) and `/ssh/known_hosts` (an `@cert-authority` line),
    over HTTP and HTTPS. The KRL is rebuilt on every revocation and hourly.
  - Teams have SSH principals (`notario-server team create|update --ssh-principals`, or the
    team page); only administrators set them.
  - Audit events `ssh.user.issue`, `ssh.host.issue`, `ssh.revoke`; metrics
    `notario_ssh_certificates_issued_total`, `notario_ssh_krl_revoked`, `notario_ssh_krl_version`.
- SSH certificates in the web UI and the CLI.
  - An **SSH** page: sign a pasted public key (user certificate, or host certificate with
    `ssh-host`), list and filter the certificates you may see, open, download and revoke them,
    and the CA keys, `known_hosts` line and sshd snippet.
  - `notario ssh login` creates `~/.ssh/notario_ed25519` when needed, gets a user certificate
    and writes it next to the key (`--principal`, `--hours`, `--key`, `--agent`); it logs in
    through the browser first when needed. `notario ssh list` and `notario ssh revoke`.
  - A new docs topic and skill reference: SSH certificates (`/docs/ssh`).
- `notario login --web`: log the CLI in through the browser. The CLI shows a code, you approve
  it on the new `/device` page (after the usual login: password, 2FA or single sign-on), and the
  CLI gets a session that acts as you for 12 hours (`[auth] cli_session_hours`, up to 720).
  `notario logout` ends it, Settings lists your command-line sessions with an **End** button,
  and everything that ends your web sessions ends them too. `notario whoami` shows the user and
  their teams. Audit events `device.approve`, `device.deny`, `auth.cli_revoke`; `auth.login`
  with `method: device`; the session's actions are recorded as `cli:<user>`.
- The installers can also install the `notario` CLI: `linux.sh --cli` puts it in
  `/usr/local/bin`, and `windows.ps1 -Cli` puts it in `C:\Program Files\notario` and the
  machine `PATH`. Both download it over HTTPS checked against the pinned root, and remove it
  with `--uninstall --cli` / `-Uninstall -Cli`. The install page shows these commands and the
  `notario login --web --fingerprint …` line.

- SSH setup from the installers, and host certificates from the CLI:
  - `linux.sh --ssh-server`: sshd trusts user certificates. The script checks the pinned CA
    fingerprint, downloads the revocation list before sshd points at it, adds a drop-in in
    `sshd_config.d` after `sshd -t`, and refreshes the list every 15 minutes (systemd timer
    or cron), keeping the old file when a download fails.
  - `linux.sh --ssh-host-token T [--ssh-host-names a,b]`: host certificates for every host
    key, `HostCertificate` lines, and a daily renewal that reloads sshd only when a
    certificate changed.
  - `linux.sh --ssh-client` and `windows.ps1 -SshClient`: the `@cert-authority` line in the
    system `ssh_known_hosts`, checked against the pinned host CA fingerprint.
  - `--uninstall` with these flags removes those pieces again.
  - `notario ssh host-cert [--key …] [--name …] [--days N] [--renew] [--token-file F]`
    writes `<key>-cert.pub` atomically; `--renew` replaces a certificate only when it is
    missing, for another key or other names, or has less than a third of its lifetime left.
  - The CLI reads `NOTARIO_CA_FILE` (a root certificate for system jobs) and
    `NOTARIO_TOKEN_FILE`.
  - The install page has an SSH section with these commands.

### Changed

- Documentation: the README is now an overview, and the guides are in `docs/` (getting started,
  deployment, the web UI, the CLI, SSH, users and teams, SSO, two-factor login, notifications,
  configuration, monitoring, operations, security, development), with screenshots of every page
  in light and dark mode. `scripts/screenshots.sh` makes the screenshots again from a demo
  server, and `scripts/check-docs.py` checks every link, image and anchor.
- `notario login --server` is optional when a server is already saved, and `--token` is needed
  only without `--web`.

- `backup` lists every key that is on a PKCS#11 token and therefore not in the backup.
- Keys that share a PKCS#11 module share one session context, and the PIN is read once per
  token.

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
