# Roadmap

Planned on 2026-12-02 after comparing Notario 0.3.0 with step-ca, Vault/OpenBao PKI, EJBCA,
FreeIPA/Dogtag and AD CS.

- **Where Notario leads:** team ownership of names, the endpoint scanner and expiry
  notifications.
- **What it lacks:**
  - SSH certificates;
  - keys in an HSM or token;
  - remote code signing and a timestamp authority;
  - metrics, SIEM export and MFA for local accounts.

**Order:** 0.4.0 hardening and operations, then 0.5.0 SSH CA, then 0.6.0 post-quantum TLS (PQ-1, added 2026-12-04; see "Post-quantum" below), then 0.7.0 code signing and TSA (planned as 0.6.0 until 2026-12-07).

**Decisions:**

- Signing keys have a per-key approval flag, off by default.
- Local MFA is TOTP (no passkeys).
- The new scopes `ssh-user`, `ssh-host` and `sign` are never part of `*`.

Later candidates, not scheduled:

- SCEP;
- ACME ARI (RFC 9773) and the ACME profiles extension;
- tls-alpn-01;
- admin-defined certificate profiles;
- a `notario agent` for non-ACME renewal;
- an inventory of external certificates;
- OCSP (low priority).

## Status

- [x] 0.4.0 slice 1: key backend abstraction (`CaKey`, PKCS#11). Done 2026-12-02 and tested with SoftHSM2 (unit round trip + e2e section 10). Committed on `feat/0.4-hardening`.
- [x] 0.4.0 slice 2: `/metrics` (Prometheus text on a separate plain-HTTP listener, off by default, optional bearer token). Done 2026-12-02; e2e 177 checks green, including SoftHSM and lego. Committed on `feat/0.4-hardening`.
- [x] 0.4.0 slice 3: audit forwarding to the SIEM (RFC 5425 syslog over TLS, flat ECS JSON). Done 2026-12-02; full e2e 187 checks green (section 6i, plus SoftHSM and lego). Committed on `feat/0.4-hardening`. Changed from the plan below: the audit table is the outbox (a cursor in `audit_forward`), not an in-memory queue, so CLI events and events written during an outage are sent too. Follow-up in the usiem repo: rules on `event.dataset:notario.audit`.
- [x] **0.4.0 released 2026-12-02** with slices 1-3 (tag `v0.4.0` on `main`). TOTP was not ready and moved out of 0.4.0.
- [x] 0.5.0 slice 1: TOTP for local accounts (section 5 below; moved here from 0.4.0). Done 2026-12-03 on `feat/0.5`; full e2e 206 checks green (section 6j, plus SoftHSM and lego). Committed on `feat/0.5`. Differences from section 5: the pending second step is in memory (like the OIDC logins), sessions record how they were opened (`sessions.auth`: password, totp, oidc), and `require_mfa_for_admins` withholds administrator rights from password-only sessions instead of redirecting. Also an admin **Reset 2FA** button and `mfa.recovery_regenerate`.
- [x] 0.5.0 slice 2: SSH CA keys, certificate encoder and KRL writer. Done 2026-12-03 on `feat/0.5`; full e2e 221 checks green (section 11, plus SoftHSM and lego). Changes from section 0.5.0 §1 below:
  - **No `ssh-key` crate.** `notario-core/src/ssh/` hand-writes the wire format, the public-key parser (bounded; ed25519, ecdsa P-256/P-384, rsa 2048-16384, sk-ed25519, sk-ecdsa), the certificate encoder and the KRL writer. Tests compare against real `ssh-keygen` (`-L`, `-Q`), and there are cargo-fuzz targets `ssh_pubkey` and `ssh_cert` in `fuzz/`. This avoids ed25519-dalek, p256/p384 and a second `rsa`.
  - **The backend follows the intermediate:** Ed25519 files sealed with `master.key` (`seal_aad`, bound to the role), or ECDSA P-256 on the intermediate's token. `ssh init` (`--file`, `--pkcs11-*`, `--key-type`, `--only`) creates only the missing CAs and appends `[keys.ssh_*]` to config.toml instead of rewriting it. `init --no-ssh` skips them.
  - PKCS#11 contexts are shared per module, and the PIN is cached per token.
  - Served now: `/ssh/user_ca.pub` and `/ssh/host_ca.pub`. The KRL route and `known_hosts` moved to slice 4 (they need `ssh_certs`).
- [x] 0.5.0 slice 3: CLI login through the web UI (device flow hosted by Notario, §2 below). Done 2026-12-03 on `feat/0.5`; full e2e 248 checks green (section 12, plus SoftHSM and lego). Changes from §2:
  - **CLI sessions are rows in `sessions` with `kind = 'cli'`**, not `api_tokens.kind`. Disabling a user, password changes and resets, "log out everywhere" and turning 2FA off (`downgrade_sessions`) end or downgrade them with no extra code, and the token pages are unchanged. Cookies only match `kind = 'web'` and bearer tokens only `kind = 'cli'`. Tokens are `notario_cli_<random>`; `ApiCaller.credential` is `Token { spec, team }` or `Session { .. }`.
  - **Pending device codes are in memory** (`device.rs`, like the pending 2FA step): 10 minutes, 5 per address, 1,000 in total, 10 wrong codes per web user then 15 minutes' pause. Migrations: `0012_cli_sessions`, then `0013_ssh` (slice 4), `0014_endpoint_kx` (PQ-1), `0015_signing` (0.7.0).
  - The session's principal comes from `web::user_principal`, shared with web sessions, so `require_mfa_for_admins` applies to CLI sessions approved from a password-only admin login.
  - `[auth] cli_session_hours` (default 12, max 720); `notario login --web [--hours]`, `notario logout`, `notario whoami` for sessions, Settings → Command-line sessions with **End**.
  - Not done: a manual look at `/device` in a real browser (the e2e drives the forms with curl).
- [x] 0.5.0 slice 4: SSH certificate issuance, revocation, `/ssh/krl` and `/ssh/known_hosts` (§3 below). Done 2026-12-03 on `feat/0.5`; full e2e 272 checks green (section 13, plus SoftHSM and lego). Decisions and changes from §3:
  - **Admins follow the same principal rules as everyone:** user name plus the `ssh_principals` of teams where the user is operator or admin. Only global admins edit team principals (CLI `team update --ssh-principals`, team page). No principals in requests beyond that set.
  - **User certificates are for people only** (web and CLI sessions; `ApiCaller::user_id()`). Tokens can only get `ssh-host`, named explicitly; `*` includes neither (`Scope::EXPLICIT`; `TokenPolicy::has`). Team layers name `ssh-host` next to `*`.
  - `ssh_certs` has no `team_id`; ownership is `user_id` for user certificates and the names for host certificates. Serials are random 63-bit. The KRL is stored in `krl_state`, rebuilt on revoke and hourly (expired certificates drop out). An unknown CA fingerprint (a replaced CA) is left out with a warning.
  - API: `POST /api/v1/ssh/user`, `POST /api/v1/ssh/host`, `GET /api/v1/ssh/certs[/{serial}]`, `POST /api/v1/ssh/certs/{serial}/revoke`. 503 (`ServiceError::Unavailable`) when the CA is not set up. `[ssh]` config: `user_hours`, `user_max_hours`, `host_days`, `host_max_days`, `user_extensions`, `host_patterns`.
  - e2e uses the local `/usr/sbin/sshd` run as the test user on port 18222 instead of an openssh-server container (no image, no root). It checks the user certificate login, the host certificate against `@cert-authority`, and the refusal after revocation (sshd rereads `RevokedKeys` per login, no restart).
- [x] Installers install the CLI (asked for on 2026-12-04, between 5a and 5b): `linux.sh --cli` → `/usr/local/bin/notario`, `windows.ps1 -Cli` → `C:\Program Files\notario` + machine PATH (registry, `%VAR%` kept unexpanded). Downloaded over HTTPS against the verified root; `--uninstall` keeps the CLI unless `--cli`/`-Cli` is also given. e2e runs `--cli` in the Debian container; full e2e 287 green. `windows.ps1` was not run on Windows: only parsed with pwsh (`mcr.microsoft.com/powershell` image) and its PATH logic tested there. The e2e SMTP sink now survives the readiness probe's dropped connection (it used to die and fail `notify run` at random). When the data disk is busy (other builds, fuzzing), SQLite passes its 10 s busy timeout and the e2e fails with "database is locked": run it with the work dir in `/dev/shm`. 5b's `--ssh-*` flags go next to `--cli`.
- [x] 0.5.0 slice 5a (slice 5 was split on 2026-12-03 so the web page could be tested on khorinis first): the **SSH** web page (`web/ssh.rs`: sign a pasted key, list with filters, detail, download, revoke, CA keys and setup snippets), `notario ssh login/list/revoke` (`crates/notario/src/ssh.rs`; key `~/.ssh/notario_ed25519` made with `ssh-keygen`, certificate written as `<key>-cert.pub`, `--agent` runs `ssh-add -t`), and the `ssh` docs topic. Done 2026-12-03; full e2e 285 checks green (section 14, plus SoftHSM and lego). No server logic changed: everything goes through `ssh.rs`.
- [x] 0.5.0 slice 5b: SSH installers and `notario ssh host-cert`. Done 2026-12-04 on `feat/0.5`; full e2e 300 checks green (section 15, plus SoftHSM and lego); `cargo fuzz run ssh_cert_parse` 7.8M runs clean. What was built:
  - **Core:** `ssh::cert::parse_line`/`parse_blob` read a certificate back (bounded, no signature check: only to decide renewals). `pubkey::read_fields` is shared with `from_blob`.
  - **CLI:** `notario ssh host-cert [--key] [--name] [--days] [--renew] [--token-file]`. `needs_renewal` renews when the certificate is missing, for another key or other names (case-insensitive), or has less than a third of its lifetime left. `NOTARIO_CA_FILE` (rustls has only the built-in roots, so system jobs need it) and `NOTARIO_TOKEN_FILE`.
  - **linux.sh:**
    - `--ssh-server`: user CA (pinned fingerprint), KRL first, `50-notario-users.conf`, `sshd -t`/`sshd -T` checks, `refresh-krl` every 15 min.
    - `--ssh-host-token`/`--ssh-host-names`: implies `--cli`; token in `/etc/notario/host-token`; `50-notario-host.conf`; daily `renew-host-cert` that reloads only on change.
    - `--ssh-client`: a `# BEGIN/END notario` block in `/etc/ssh/ssh_known_hosts`.
    - Helpers in `/usr/local/lib/notario` (`reload-sshd` tries `systemctl try-reload-or-restart`, OpenRC, the pid file); the root copy is `/etc/notario/root.crt`.
    - Jobs: a systemd timer, else `/etc/cron.d`, else a warning.
    - `--uninstall --ssh-server` removes all sshd pieces (drop-ins first), `--uninstall --ssh-client` the block.
  - **windows.ps1 -SshClient:** the block in `%ProgramData%\ssh\ssh_known_hosts`; the fingerprint is computed in PowerShell and compared with `-cne` (base64 is case-sensitive).
  - **e2e section 15:** the CLI on the host, then the installer in an `ubuntu:26.04` container (`/run/sshd` created and `pam_loginuid` made optional, as Docker needs), a login as `deploy` with host-key checking through the installed known_hosts, revocation through `refresh-krl`, failed and invalid KRL downloads, renewal with SIGHUP, and the uninstall.
  - **Not tested on a real system yet:** systemd timers (the container has no systemd), and `windows.ps1 -SshClient`/`-Cli` on Windows.
- [x] Docs slice: README cut to an overview (about 120 lines); its sections moved into `docs/` (getting started, deployment, configuration, users and teams, SSO, 2FA, notifications, monitoring, operations, security, development), plus new `docs/web-ui.md` (a tour with a screenshot per page) and `docs/cli.md`.
  - **`scripts/screenshots.sh`:** a demo server in `/dev/shm` (ports 28080/28443, `http_url`/`https_url` set to `ca.lan`, scheduled scans off so only the 4 demo endpoints show) with made-up teams, users, certificates, endpoints (`openssl s_server` on 127.0.0.2-4), tokens and SSH certificates; then `scripts/screenshots.py` in `notario-screenshots:1.65.2` (the `mcr.microsoft.com/playwright/python:v1.65.2-noble` image ships the browsers but not the Python package, so the script builds this image once). 19 pages × light/dark → `docs/images/` (4.2 MB after optipng). The CLI's host name is set to `laptop`, and the work dir path is shown as `/var/lib/notario`.
  - **`<picture>` with `prefers-color-scheme`** in README and guides, so GitHub shows the reader's theme.
  - **`scripts/check-docs.py`:** relative links, images and GitHub heading anchors in `*.md` and `docs/`; run by e2e section 7.
  - UI items seen in the screenshots: at 1280 px the nav wraps "Docs" onto a second line; the footer shows 0.4.0 until the version bump (re-run `scripts/screenshots.sh` after bumping to 0.5.0, so the images show it).
- [x] **0.5.0 released 2026-12-04** (tag `v0.5.0` on `main`): TOTP, CLI login through the browser, the SSH CA, the installers' CLI and SSH setup, and the `docs/` guides with screenshots regenerated at 0.5.0. The nav wrap at 1280 px is still open (a small CSS fix).
- [x] PQ-1 (TLS part): hybrid post-quantum key exchange. Done 2026-12-07 on `feat/pq-1`. e2e 285 checks green with SoftHSM: `SKIP_ACME=1`, and no Docker on archolos, so lego, the installer containers and the pwsh parse were skipped. What was built:
  - **aws-lc-rs provider, X25519MLKEM768 first:** rustls, tokio-rustls, axum-server (`tls-rustls-no-provider`), reqwest (`rustls-tls-webpki-roots-no-provider`) and lettre (`aws-lc-rs`).
    - reqwest and axum-server have no provider of their own, so `tls::ensure_provider()` (server) and `client::ensure_provider()` (CLI) install it before every client is built. Without it, reqwest panics, as the unit tests did.
    - No cmake was needed on Linux. The Dockerfile installs cmake and nasm anyway, for the Windows cross-build. Verified 2026-12-07: `docker build` works, including the Windows `notario.exe` cross-build, and the full e2e passes 305 checks with Docker and SoftHSM and nothing skipped.
  - **Scanner:** migration `0014_endpoint_kx` (`tls_version`, `kx_group`).
    - It is shown under **Serving** on the Endpoints page (a post-quantum or classical badge) and in the API as `tls_version`, `kx_group` and `post_quantum`.
    - The unit test `probe_reports_the_key_exchange_group` runs a rustls server per group set.
  - **e2e section 6d2:**
    - `openssl s_client -groups X25519MLKEM768` negotiates the hybrid group.
    - X25519, and TLS 1.2 with P-256, still work. TLS 1.2 with only P-384 fails against a P-256 certificate, which is correct: in TLS 1.2 the groups also limit the certificate curve.
    - The scanner check runs against `openssl s_server -groups`.
  - `docs/post-quantum.md`, linked from README, docs/README.md and web-ui.md.
  - archolos lacks `unzip`; for the e2e, put a stand-in on PATH or install it.
- [x] PQ-1 (rest): our own `ring` use moved to aws-lc-rs; `ring` is no longer in the tree (`cargo tree -i ring` is empty). Done 2026-12-07. The API is ring-compatible apart from test helpers (`EcdsaKeyPair::from_pkcs8` without rng, `RsaKeyPair::public_key()`). That means about 25 call sites (digest, hmac, signature verify, `EcdsaKeyPair::from_pkcs8` has no rng argument in aws-lc-rs), rcgen `aws_lc_rs`, x509-parser `verify-aws` and webpki `aws-lc-rs`.
- [x] **0.6.0 released 2026-12-07** (tag `v0.6.0` on `main`): hybrid post-quantum TLS (X25519MLKEM768), the scanner's key-exchange inventory, aws-lc-rs instead of ring, and serde_json 1.0.157. The roadmap's 0.6.0 (code signing and TSA) became 0.7.0.
- [x] **0.7.0 released 2026-12-08** (tag `v0.7.0` on `main`): the RFC 3161 TSA, managed code-signing keys, the signing API with the `sign` scope and four-eyes approval, `notario sign file|digest` for signtool, GitHub Actions CI (Linux, Windows, macOS), and the PKCS#11 build fix for Windows.
  - [x] Slice 1: RFC 3161 TSA (§4 below). Done 2026-12-07 on `feat/0.7`. Decisions and changes from §4:
    - **Crates:** `cms = "=0.3.0-rc.2"` without its builder; `der` 0.8 derive for TSTInfo, TimeStampReq and the ESS structures; `x509-cert` 0.3. Nothing new in the lockfile. No fallback to hand-built DER was needed.
    - **Strict DER:** the fuzzer found within seconds that `der` accepts an explicit `certReq FALSE`, a DEFAULT value DER forbids. `parse_request` now requires the request to re-encode to the exact input bytes.
    - **The default key is RSA-3072** (like code signing), with `--key-type ecdsa-p256|ecdsa-p384|rsa4096`. It follows the intermediate: a file sealed with AAD `notario:tsa`, or the token. Token labels are `notario-tsa-<date>`, so `--replace` never collides.
    - **The default policy OID is `1.3.6.1.4.1.32473.1`**, the IANA documentation PEN (RFC 5612). `2.25.<uuid>` was ruled out: const-oid only takes 32-bit arcs, and Windows probably doesn't either. Set your own PEN in `[tsa] policy_oid`.
    - **The certificate:** `Profile::Timestamping` is not in `Profile::ALL`, and `issue_leaf` refuses it. `CertificateAuthority::issue_timestamping` adds the EKU as a critical custom extension, because rcgen writes EKU non-critical. The TSA certificate goes into `certificates`, so it gets expiry mails and can be revoked; renewing it from the UI fails on purpose.
    - **Signed attributes:** contentType, messageDigest and signingCertificateV2, with an ESSCertIDv2 (SHA-256 default, so DER leaves the algorithm out) that includes issuerSerial. There is no signingTime and no `tsa` name. The token's certificates are the TSA certificate plus the intermediate.
    - **HTTP:** 415 for a wrong content type, 413 over 4 KiB, 503 before `tsa init`. Refusals are 200 with a rejection inside. Signing runs in `spawn_blocking` behind `tsa.max_concurrent` (8).
    - **Tests:**
      - **Unit:** every key type, imprint, refusal and failInfo bit, plus `openssl ts -verify` (incl. `-queryfile`) when openssl is on PATH.
      - **e2e section 16, plus a TSA on SoftHSM in section 10.**
      - **Fuzzing:** `cargo fuzz run tsa_request`: 8.4M runs in 15 min, clean after the fix.
      - **Full e2e:** 331 checks green, with Docker, SoftHSM and lego and nothing skipped (work dir in `/dev/shm`).
    - **Checked on the win11 VM on 2026-12-07** (build 26200, signtool 10.0.28000 from the NuGet package; only `signtool.exe` + `mssign32.dll` in a temp dir, without the manifests or the package's `wintrust.dll`, which break side-by-side loading):
      - **Results:** `signtool sign /tr`, and `signtool timestamp /tr` on an already signed EXE and a `.ps1`, with an RSA-3072 TSA and then an ECDSA P-256 one after `--replace`. `signtool verify /pa /tw` gives "Successfully verified", 0 warnings, and the timestamp chain Root → Intermediate → TSA. Files timestamped by the old RSA key still verify after the rotation (checked by the TSA certificate's SHA-1 in `/v` output).
      - **Setup:** a throwaway server on archolos, reached from the guest through `ssh -R 18080`. The root went into `LocalMachine\Root` and the intermediate into `LocalMachine\CA`, and both were removed afterwards. The VM is stopped.
      - **Finding:** Windows PowerShell 5.1's `Set-AuthenticodeSignature -TimestampServer` sends the legacy Authenticode request (base64 `SPC_TIME_STAMP_REQUEST`, 1.3.6.1.4.1.311.3.2.1, as `application/octet-stream`), not RFC 3161, so it gets a 415. The docs now say to sign the script, then run `signtool timestamp /tr`. Serving the legacy protocol is a candidate for later.
      - **Gotcha:** `Get-AuthenticodeSignature` on a copy of a catalog-signed system binary (`whoami.exe`) reports the Microsoft catalog signature, not the embedded one. Test with unsigned binaries, or read `signtool verify /v`.
    - **Not tested yet:** a timestamp on an MSI, and ECDSA TSA keys on Windows versions before 11.
  - [x] Slice 2: managed signing keys (§1 below). Done 2026-12-07 on `feat/0.7`. Decisions and changes from §1:
    - **`signing_keys`** (migration `0015_signing`) has `key_type`, `created_at` and `retired_at` on top of the planned columns. `team_id` is nullable (no team: administrators only) and `ON DELETE SET NULL`.
    - **`key_ref`:** a file key is PKCS#8 sealed with AAD `notario:signing-key:<name>`; a token key is the `KeyConfig` JSON (module, token, label, PIN file, never the PIN). File keys live in the database, not in files, so `backup` already covers them.
    - **`certificates.exportable`:** `key_pem` and `pfx` refuse with 403, `has_key()` is false (so the ZIP leaves the key out), and the API shows `"exportable"`. Renewal keeps `exportable = 0`, and `signing_key_follow_renewal` moves the key to the new serial.
    - **CLI:** `signing-key create` (`--team`, `--cn`, `--org`, `--days`, `--key-type`, `--pkcs11` for the intermediate's token or `--pkcs11-module/-token/-pin-file`, `--key-label`, `--approval`), plus `list`, `show` (opens the key and compares its SPKI with the certificate), `update --approval on|off` and `retire` (revokes the certificate with cessationOfOperation; a token key stays on the token).
    - **Web:** a `/signing` page and `/signing/{name}`. Administrators create, switch approval and retire. Team members see their teams' keys, and other keys answer 404. The nav link shows for administrators and team admins. The certificate page names the managed key.
    - **Creation goes through `issue_managed`:** `enforce` applies with the web admin's principal; the CLI has none. Team limits are not applied to the key's team, because only administrators create keys.
    - **`codesign::load_key`** (blocking) is the hook for slice 3.
    - **Audit:** `signing_key.create`, `.update` and `.retire`, with target `signing-key:<name>`, which `scope_for` adds for team audit views.
    - **Tests:** e2e section 17, plus a P-256 signing key on SoftHSM in section 10. Full e2e: 351 checks green, with Docker, SoftHSM and lego and nothing skipped. The run caught `--approval on|off` being parsed as a bare flag (clap treats `bool` as `SetTrue` even with a value parser); fixed with `ArgAction::Set`.
  - [x] Slice 3a: the signing API (§2). Done 2026-12-07 on `feat/0.7`. Slice 3 was split: the server side first, the client (`notario sign`, §3) in 3b. Decisions and changes from §2:
    - **Core:** `CaKey::sign_digest(DigestAlg, digest)`. File keys use aws-lc-rs `sign_digest` (PKCS#8 from rcgen); token keys use raw `CKM_ECDSA`, or `CKM_RSA_PKCS` over a SHA-256/384 DigestInfo. **ECDSA keys only sign the digest that matches their curve** (P-256/SHA-256, P-384/SHA-384): aws-lc-rs has no cross pairs, and Authenticode pairs them the same way. So a P-384 key needs `signtool /fd sha384`. RSA signs both.
    - **Scope `sign`:** explicit (never in `*`), for tokens too. Team role `admin` has it; operators don't. Key grants: a team grant reaches its team's keys; a global grant every key when unrestricted (administrators); a token can narrow with `signing_keys` (new column `api_tokens.signing_keys`), and a global token must list them (`TokenSpec::check_signing`, checked at creation; at call time an unlisted global token reaches nothing). Keys outside the caller's teams answer 404.
    - **`sign_requests`** (migration `0016_sign_requests`): 128-bit random hex ids, status `pending|signing|signed|denied|expired|failed`. Decisions claim the row with a conditional `UPDATE … WHERE status = 'pending' AND expires_at > now`, so two approvers can't both sign. **The signature is made at approval** and stored (it is not secret); the requester fetches it from `GET /sign/{id}`. 50 pending per key, 1 h expiry, an hourly sweep marks expired and deletes finished rows after 90 days. Retiring a key denies its pending requests.
    - **Four-eyes:** only people (web or CLI session) decide: administrators, or admins of the key's team. Refused when the approver is the requester, or the user who created the requesting token (`token_person` from `api_tokens.created_by`; tokens made on the server CLI have no person).
    - **API:** `POST /sign` (8 KiB body limit), `GET /sign/keys`, `GET /sign/keys/{k}/cert` (`?format=der`, `?chain=true`), `GET /sign/{id}`, `GET /sign/requests`, `POST /sign/{id}/approve|deny`. Web: a Requests table with Approve/Deny on `/signing/{name}`, a "N waiting" badge in the list, and a **Signing keys** field on the tokens page.
    - **Audit/metrics:** `sign.request` (also refusals, outcome denied), `sign.approve`, `sign.deny`, `sign.issue` (under the requester, with `approved_by`). `notario_signatures_total{outcome}`; failures also count in `notario_signing_errors_total{operation="code"}`.
    - **Tests:** unit (digest signatures for every key type verify as message signatures, mismatches refused, SoftHSM digest signing incl. RSA/SHA-384, authz key grants, digest decoding), e2e section 18 plus a token-key signature in section 10. Full e2e: 371 checks green on the first run, with Docker, SoftHSM and lego and nothing skipped.
    - **Windows:** the PowerShell `/dg` → API → `/di` flow in `docs/code-signing.md` was checked in 3b.
  - [x] Slice 3b: `notario sign digest|file` (§3). Done 2026-12-07 on `feat/0.7`. Decisions and findings:
    - **`crates/notario/src/sign.rs`:** `sign digest FILE.dig…` (any OS) writes `<file>.dig.signed`; `sign file FILES…` fetches the DER certificate, runs `signtool sign /fd <alg> /f cert /dg <tmp>`, signs each `<name>.dig`, runs `signtool sign /di <tmp>` and `signtool timestamp /tr <tsa> /td <alg>`, then deletes the temp dir. The digest algorithm defaults to the key's (`GET /sign/keys`), so P-384 keys get SHA-384. Approval: prints the request id and the key page, polls every 3 s up to `--wait` (1 h), reports a denial with the note. `.dig` files are bounded (1 KiB, base64 only); files with the same name in one run are refused.
    - **Finding: signtool 10.0.28000 refuses every `https://` timestamp URL** ("SignTool Error: Invalid Timestamp URL"), even on port 443 with a trusted certificate. So `GET /api/v1/ca` now lists `urls.tsa` (the HTTP base), `sign file` uses it by default and refuses an `https://` `--tsa`. The docs (code-signing, timestamping, skill) say to give signtool the `http://` URL.
    - **Checked on the win11 VM on 2026-12-07** (signtool 10.0.28000, `notario.exe` cross-compiled on archolos with clang-cl + lld-link + `~/.xwin`, `llvm-lib` from `/usr/lib/llvm-21/bin`):
      - **Results:** `notario sign file` on an EXE, a `.ps1` and an MSI with an RSA-3072 key; an EXE and an MSI with ECDSA P-256; an EXE with ECDSA P-384 (file hash sha384). `signtool verify /pa /tw /v` gives "Successfully verified", 0 warnings and a timestamp for every file; `Get-AuthenticodeSignature` says `Valid` for the script. The approval key: `notario.exe` waited, the request was approved on the web page, and the signed file verified. The documented PowerShell flow (no `notario.exe`, DER certificate for `/f`) verified too. The digest file is `<file>.dig` (44 bytes for SHA-256).
      - **Setup:** a throwaway server on archolos (ports 19080/19443) reached through `ssh -R`, `ca.lan` in the guest's hosts file, the root in `LocalMachine\Root` and the intermediate in `LocalMachine\CA`. The MSI was built in the guest with the Windows Installer COM API (a `Property` table and summary information; nothing installed). Everything was removed afterwards, and the VM is stopped.
    - **Tests:** unit (digest files, names); e2e section 19 with a stand-in `signtool` script that does `/dg` with openssl, checks the signature on `/di` and timestamps through `/tsa`. Full e2e: 377 checks green, with Docker, SoftHSM and lego and nothing skipped.
    - **Not done:** signtool-rs and battleguard xtask integration (separate repositories); a cross-built `notario.exe` in the release artifacts.
- [ ] PQ-2 (conditional, later): an opt-in ML-DSA hierarchy alongside the ECDSA one, once clients beyond Chrome verify ML-DSA.
- [x] **0.8.0 released 2026-12-11** (tag `v0.8.0` on `main`; planned 2026-12-10 on `feat/0.8`, see the section below): the CRL's Issuing Distribution Point and invalidity date, the OCSP responder at `/ocsp` with stapling in the scanner, the inventory of certificates from other CAs, the tamper-evident audit log, and lettre 0.11.26 for RUSTSEC-2026-0665..0669.
  - [x] Slice 1: CRL hygiene (Issuing Distribution Point, invalidity date). Done 2026-12-10. Full e2e 365 checks green with Docker (`sg docker -c`); SoftHSM skipped (not installed on archolos).
    - `parse_time` (API) also reads `datetime-local` (`2026-01-02T03:04`, as UTC), so the web form and API share one parser; `compromised_at` takes ages like `2d`.
    - The IDP URIs come from parsing every unexpired certificate's PEM on each CRL refresh (hourly and on revoke); cheap at homelab scale.
    - The same day, `cargo deny` started failing on `main` too: RUSTSEC-2026-0665..0669 in lettre 0.11.24 (one is SMTP command injection). Fixed by bumping to 0.11.26 in its own commit; worth a 0.7.1 for khorinis.
  - [x] Slice 2: OCSP responder. Done 2026-12-11. Full e2e 387 checks green with Docker (section 20; SoftHSM skipped); `cargo fuzz run ocsp_request` 30.4M runs in 15 min, clean. Changes from §2 below:
    - **TSA and OCSP share one code path:** `keystore::Delegate` (paths, sealing AAD, `[keys.<name>]`, token generation) and `delegate_init` (replaces `tsa_init`). Everything 0.7.0's `tsa init` wrote still loads (same files, AAD `notario:tsa`, `[keys.tsa]`); the upgrade test from the khorinis backup must confirm it before release.
    - **The responder certificate's EKU is not critical** (rcgen's standard `OcspSigning`), the usual form; ocsp-nocheck is set, and it carries no OCSP URL itself. Default ECDSA P-256, 365 days, at most 730.
    - **AIA:** `Inner::ca_urls()` adds the OCSP URL once the responder is loaded and `[ocsp] aia` (default on); only `signer` issuance and `delegate_init` use it.
    - **Cache:** whole responses keyed by request DER, only for requests without a nonce, kept for half of `validity_hours`; cleared on any revocation; 10,000 entries then starts over. GET answers carry `Cache-Control: max-age`.
    - **Stapling:** rustls shows a stapled response only to the verifier, so the scanner builds a client config per probe (migration `0018_endpoint_ocsp`, so external certificates move to 0019 and the audit chain to 0020).
    - **Skill:** no new topic; the stapling note is in the services topic, the rest in `docs/revocation.md`.
    - **e2e gotcha:** `fail()` exits at once and the EXIT trap only killed the server, so a failed stapling check left `openssl s_server` holding 18446 for the next run. Section 20 now adds `$TPID` to the trap. Section 6d has the same leak on failure.
    - **Not done yet:** `certutil -verify -urlfetch` on the win11 VM; the SoftHSM variant in section 10 (no SoftHSM on archolos).
  - [x] Slice 3: inventory of certificates from other CAs. Done 2026-12-11. Full e2e 398 checks green with Docker (section 21; SoftHSM skipped), run under the shared `flock /srv/codespace/.heavy-gate.lock` agreed between sessions on archolos that day. Changes from §3 below:
    - **No `team_id` column:** owners come from the names (SANs, else the CN) each time, with the same team-pattern match as endpoints, so they follow team changes. Visible to a principal when one name is within a read grant; importable, mutable and removable when every name is within an issue grant (otherwise administrators only).
    - **Key:** the SHA-256 as plain lowercase hex (`external::key`, which also accepts the colon form); the first `source` is kept on later sightings. `upsert` reports "new" by checking before the insert (a timestamp comparison failed for two sightings within one second).
    - **Web:** `/external` and `/external/{sha256}`, linked from the Endpoints page instead of the nav (the nav already wraps at 1280 px).
    - **Notify:** a separate digest section and `external[]` in JSON webhooks; sent-once per threshold under kind `external`. `notify run` prints the external count only when there is one, so its existing output is unchanged.
  - [x] Slice 4: tamper-evident audit log. Done 2026-12-11. Full e2e 406 checks green with Docker (section 22; SoftHSM skipped), under the shared heavy-gate lock. Changes from §4 below:
    - **No process mutex:** every write is one `BEGIN IMMEDIATE` transaction (`audit_chain::insert`), which serialises the server and `notario-server` commands alike. Ids are explicit (`max(head, anchor) + 1`), so they never restart after retention empties the table.
    - **Hash:** SHA-256 over the previous hex hash, `\n`, and the JSON array `[id, ts, actor, client_ip, action, target, outcome, detail]` with `detail` as stored text. Checkpoint timestamps are over SHA-256 of `notario-audit-checkpoint\n<id>\n<hash>`; `tsa::request_for_sha256` and `tsa::verify_response` in core.
    - **Backfill:** at serve start and inside every write (a partial index on unhashed rows keeps that cheap), so binaries older than 0.8 writing to the same database don't break the chain.
    - **Retention changed:** deletes the leading run of events older than the cutoff (by id), not every old `ts`; an old-dated event in the middle waits. In CHANGELOG under Changed.
    - **Verify** reports a missing-id gap, an event that doesn't chain, a checkpoint whose event is gone or different, and a timestamp that doesn't verify against the current intermediate (so checkpoints from before an intermediate rotation show as problems). The result is kept in `audit_chain` for the Audit page (administrators) and `notario_audit_chain_ok`.
    - **SIEM:** forwarded events carry `notario.hash`. Follow-up in the usiem repo: alert when hourly `audit.checkpoint` events stop, or a `notario.hash` changes for an `event.id`.
    - **Found while testing:** not every byte of a timestamp token is signed (CMS `digestAlgorithms`, the carried intermediate), so the tamper test flips only signed parts.
- [x] **0.8.0 before release:** the screenshots for `/external` and the Audit page badge.
  - [x] Screenshots, 2026-12-11: `scripts/screenshots.sh` now also runs `tsa init` and `ocsp init`, staples an OCSP response on the grafana endpoint, imports two external certificates (one expiring in 12 days, one muted, beside the scanner's `switch.lan`), and makes an audit checkpoint and a verification. New shots `external` and `external-cert`; `endpoints` and `audit` retaken; the other pages kept, since only their timestamps changed. optipng isn't installed on archolos; it ran in a throwaway container of the Playwright image. At release, all 42 images were taken again with the 0.8.0 footer.
  - [x] Upgrade test, 2026-12-11, on a copy of `notario-20261208-155030-0.7.0-signing` in `/dev/shm` (deleted after), with the config's outbound features off (OIDC, audit forwarding, scanner, notifications; 127.0.0.1 ports; no PROXY protocol). `notario:0.7.0` (`--network none`) read it first. With the 0.8 debug build:
    - migrations 17-20 applied, and every existing table kept its row count;
    - `status` is the same apart from the new OCSP line; the 0.7.0 sealed `tsa.key` and the `myrtana` signing key load;
    - at serve start 65 audit events were backfilled, a checkpoint was timestamped by the 0.7.0 TSA key, and `audit verify` is intact;
    - a timestamp verifies with `openssl ts`, and the CRL verifies. Its IDP lists `ca.myrtana.local` and `notario.myrtana.local` as well as the current URL, so certificates from before the rename keep matching it.
    - **Not covered:** edge ACME renewal with EAB, OIDC login, the 0.8 Docker image.
  - [x] SoftHSM e2e, 2026-12-11: full run 425 checks green, nothing skipped (SoftHSM installed on archolos that day). Section 10 now also puts the OCSP key on the token, and checks that an answer signed there verifies and says revoked. The section's ports were fixed at 18090/18453 and collided with terrario's `tsrv` demo on 18090; they now come from the OS.
  - [x] Windows, 2026-12-11, on the shared win11 VM (with the terrario session's agreement; undone afterwards). A throwaway server on archolos was reached through `ssh -R 19080`, `ca.lan` was in the hosts file, and the test root and intermediate were in LocalMachine Root/CA. `certutil -verify -urlfetch` gave `Verified "OCSP"` for a good certificate and `Revoked "OCSP"` plus `CERT_TRUST_IS_REVOKED`, `Leaf certificate is REVOKED (Reason=1)`, for a revoked one. The CRL was `Verified` for both. Findings:
    - **Clock skew:** the guest clock was about 7 h fast, and Windows called the 4 h answers `Expired "OCSP"` while the 7-day CRL still verified. With `[ocsp] validity_hours = 24` both verified. A client whose clock is ahead by more than `validity_hours` falls back to the CRL. Documented in `docs/revocation.md`.
    - **The intermediate itself:** `CERT_TRUST_REVOCATION_STATUS_UNKNOWN` (`CRYPT_E_NO_REVOCATION_CHECK`), because it carries no CRL URL (the root's CRL is offline). The leaf check passes. Clients that demand revocation for the whole chain would soft-fail. Candidate for later: a root CRL URL in the intermediate, published by hand (`notario root crl`).

Notes for later slices:

- Known e2e flake (seen once, 2026-12-03, section 6g): when the background endpoint scan
  finishes before `notify run`, the digest subject also says "1 endpoint needs attention",
  and the exact-subject grep at `e2e.sh:362` fails. Loosen that check, or wait for the scan
  before the run.
- Slice 5: the KRL must be fetched before sshd points at it (a missing `RevokedKeys` file refuses
  every key). The installer's timer should keep the old file when a download fails.
- Slice 4: `CertRequest` refuses empty principals, serial 0, commas and spaces in principals,
  and duplicate options. Issuance picks the extensions (`permit-pty` and so on) and random
  non-zero serials. Token signing must go through `spawn_blocking`, as the intermediate does.
- `Inner.ssh` (`keystore::SshCas`) holds `Option<SshCaKey>` per CA. Issuance must return a
  clear error when a CA is `None` (an install that hasn't run `ssh init`).

- `CaKey::sign_message` (`notario-core/src/signing.rs`) is the hook for the SSH CA, the TSA and
  signing keys. They can use `Pkcs11Key::open` and `generate` with their own labels.
- SoftHSM2 without root: `apt-get download softhsm2 libsofthsm2 softhsm2-common`, `dpkg -x`
  them into a scratch dir, then set `SOFTHSM2_UTIL` and `SOFTHSM2_MODULE` for `scripts/e2e.sh`.
- Not tested yet: a real YubiKey (`libykcs11`), and Docker USB passthrough.

## 0.4.0: hardening and operations

### 1. Key backend abstraction (notario-core)

- New `notario-core/src/signing.rs`:
  - `enum CaKey { Software(rcgen::KeyPair), Pkcs11(Pkcs11Key) }`.
  - It implements rcgen 0.14 `SigningKey` + `PublicKeyData`, plus a plain
    `fn sign(&self, msg) -> Result<Vec<u8>>` that SSH, the TSA and code signing reuse later.
- `CertificateAuthority.key` (`ca.rs:162-200`) becomes `CaKey`:
  - `issuer()` is generic over it;
  - the SPKI check in `new()` (`ca.rs:179`) uses `PublicKeyData::der_bytes`.
- PKCS#11 support uses the `cryptoki` crate (Apache-2.0, allowed by deny.toml) behind a cargo
  feature `pkcs11`. It is on in release and Docker builds.
  - `Pkcs11Key` holds module path, token, key label/id and PIN (from file, env or systemd
    credential, like `read_passphrase` `main.rs:476`).
  - It opens a session per sign and handles ECDSA P-256/P-384 and RSA-PKCS#1 (YubiKey PIV,
    SoftHSM2, tpm2-pkcs11).
- Server signing calls (`signer.rs:161,187,201,229`, the CRL at `ca.rs:316`) go through
  `spawn_blocking`.

### 2. Server wiring

- Config: `[keys.intermediate] backend = "file" | "pkcs11"`, `module`, `token_label`,
  `key_label`, `pin_file`. File stays the default.
- `init --pkcs11 ...` generates a non-extractable key on the token and writes the CSR (around
  `main.rs:410-452`).
- `load_intermediate_key` (`main.rs:499`) and `load_state` (`main.rs:533-568`) choose the
  backend.
- `backup` (`main.rs:844-851`) skips the key file for PKCS#11 and prints a warning.
- README: moving the live khorinis intermediate to a YubiKey means a planned intermediate
  rotation (the existing procedure). Document USB passthrough for Docker.

### 3. Prometheus `/metrics`

- `[metrics] enabled = false`, `listen = "127.0.0.1:9469"`, optional `bearer_token_file`.
- It runs as a separate listener in `serve()` (`main.rs:868-925`), so the edge never exposes it.
- The text exposition is written by hand (no new dependency).
- A `Metrics` struct of atomics goes in `Inner` (`state.rs:12-32`).
- Counters:
  - issued, renewed and revoked, by profile and source;
  - ACME orders and failures;
  - HTTP responses by status class (a layer next to `client_ip_layer`);
  - audit events by outcome;
  - notification failures.
- Gauges, refreshed on the hourly tick in `jobs.rs:22-30`:
  - active certificates;
  - certificates expiring within 7 and 30 days;
  - CRL age and seconds to next update;
  - days until the intermediate expires;
  - endpoints with problems.

### 4. SIEM audit forwarding

- `[audit.forward] enabled, target = "corristo.myrtana.internal:6514"`, `tls = true`,
  `ca_file`, `format = "ecs"`.
- Transport: RFC 5424 syslog over TLS with octet counting (RFC 5425). This is what usiemd
  accepts on 6514.
- `audit::record` (`audit.rs:116-142`) sends to a bounded `mpsc` held in `Inner`. A tokio task
  connects, sends and reconnects with backoff.
  - When the queue is full, events are dropped and counted in a metric. The database stays the
    system of record.
- The message body is ECS-shaped JSON with `event.action`, `event.outcome`, `user.name`
  (actor), `source.ip`, `notario.target` and `notario.detail`.
- Follow-up in the usiem repo (not in this plan): a `notario` parser.

### 5. TOTP for local accounts (done in 0.5.0 slice 1)

- Migration `0011_mfa.sql` (`0010` is the audit forward cursor):
  - `user_totp(user_id PK, secret_enc, enabled_at, last_step)`. The secret is sealed with
    the `KeyVault` (`crypto.rs:44-69`).
  - `user_recovery_codes(user_id, code_hash, used_at)`.
- RFC 6238 is implemented with ring `HMAC_SHA1_FOR_LEGACY_USE_ONLY`: 30 s step, ±1 step, and
  `last_step` blocks replays.
- The QR code is a server-side SVG using the `qrcode` crate (MIT/Apache, no JS).
- Login (`web/mod.rs:369-422`):
  - After the password check, a user with TOTP gets a 5-minute pending cookie instead of
    `open_session`. `/login/2fa` checks the code under the same `login_limiter` and then calls
    `open_session`.
  - OIDC logins (`web/sso.rs:147`) are not affected.
- Enrolment and disabling are on the settings page (`templates/web/settings.html`), with 10
  recovery codes shown once.
- `notario-server user reset-mfa <name>` is the break-glass reset.
- Option `auth.require_mfa_for_admins = false`. When true, a password-login administrator
  without TOTP is sent to enrolment.
- Audit:
  - `mfa.enroll`, `mfa.disable`, `mfa.reset` and `mfa.recovery_used`;
  - `auth.login` detail gains `mfa: true`.

### e2e (new section 10, before the summary at `e2e.sh:505`)

- SoftHSM2:
  - `init --pkcs11`, sign the CSR, issue a certificate and `openssl verify` it;
  - check the CRL is signed by the token key.
  - The section is skipped if `softhsm2-util` is missing.
- `/metrics`: scrape it and grep the counters after an issuance.
- Forwarding: a python TLS syslog catcher receives a `cert.issue` event.
- TOTP: enrol with a computed code (python `hmac`), log in with a code, see a replay refused,
  log in with a recovery code.

---

## 0.5.0: SSH certificate authority

### 1. Keys and core

- No SSH library (decided in slice 2): `notario_core::ssh` encodes certificates
  (`cert::sign(&CertRequest, &SshCaKey)`) and KRLs (`Krl::encode`) itself.
- There are two CAs, `ssh-user-ca` and `ssh-host-ca`. Each uses Ed25519 in a file (sealed by
  the vault) or ECDSA on PKCS#11.
- `notario-server ssh init` creates them on existing installs; `init` creates them on new ones.
  Backup includes them.
- KRL: a small hand-written writer in `notario-core/src/ssh/krl.rs` (OpenSSH PROTOCOL.krl,
  one certificate section per CA, ranges for runs of 3 or more). It is tested with
  `ssh-keygen -Q -f krl`. Serial 0 can't be revoked, so issuance must never use it.

### 2. CLI login through the web UI (device flow hosted by Notario)

- Notario runs the device flow itself instead of the identity provider. It reuses the existing
  web login (SSO, or password + TOTP), so Authelia needs no device-grant support.
- `POST /api/v1/device` returns `device_code`, `user_code` and `verification_uri`
  (`/device`).
- On `/device` the user logs in, sees the code, client IP and requested lifetime, and confirms.
- The CLI polls `POST /api/v1/device/token` (RFC 8628 errors `authorization_pending` and
  `slow_down`) and receives a **user session token**:
  - 12 h by default, a row in `sessions` with `kind = 'cli'` (decided in slice 3; see Status);
  - it acts as `Principal::from_memberships` of that user, not as a token layer;
  - it is audited as `cli:<user>`.
- Migration `0012_cli_sessions.sql` (slice 3) adds `sessions.kind` and the CLI session
  columns; pending device codes are in memory. `0013_ssh.sql` (slice 4) adds `ssh_certs` and
  `krl_state`.
- CLI: `notario login --web` (`client.rs:174`). The config stores the token and its expiry.
  `notario logout` revokes it.

### 3. Issuance

- `ssh_certs(serial, ca_kind, key_id, principals JSON, pubkey_fp, valid_after,
  valid_before, requested_by, team_id, revoked_at)`.
- **User certificates:**
  - `POST /api/v1/ssh/user {public_key, principals?, hours?}`.
  - Principals are the username plus the team's `ssh_principals` (a new JSON column on
    `teams`) for every team where the user is at least an operator.
  - Default 16 h; `ssh.user_max_hours = 24`.
  - Extensions: pty and port/agent forwarding, configurable.
  - Scope `ssh-user` (all roles, session tokens only by default).
- **Host certificates:**
  - `POST /api/v1/ssh/host {public_key, names[]}`.
  - Names are checked with `NamePattern` (`scope.rs:60-113`) against the token's and team's
    patterns.
  - Default 30 days.
  - Scope `ssh-host` (operator and above; explicit on tokens).
- Revocation: `POST /api/v1/ssh/{serial}/revoke` regenerates the KRL under a lock, as
  `refresh_crl` does (`signer.rs:262`). The KRL is also refreshed on the hourly job.
- Public routes (`public.rs:103-141`):
  - `/ssh/user_ca.pub` and `/ssh/host_ca.pub`;
  - `/ssh/krl`;
  - `/ssh/known_hosts` (an `@cert-authority` line with `ssh.host_patterns`, default from
    `acme.allowed_suffixes`).
- Audit: `ssh.user.issue`, `ssh.host.issue`, `ssh.revoke`, `device.approve`,
  `device.deny`. `scope_for` (`audit.rs:157-196`) learns SSH targets so teams see their events.

### 4. Clients and installers

- `notario ssh login`:
  - logs in through the web if there is no valid session;
  - uses or creates `~/.ssh/notario_ed25519` and writes `-cert.pub`;
  - with `--agent`, runs `ssh-add -t <ttl>`;
  - works on Linux and Windows.
- `notario ssh host-cert --token ... [--renew]` signs `/etc/ssh/ssh_host_*_key.pub`.
- `linux.sh` gains three opt-in flags:
  - `--ssh-client`: adds the `@cert-authority` line to `/etc/ssh/ssh_known_hosts`.
  - `--ssh-server`:
    - installs `TrustedUserCAKeys` and `RevokedKeys` (the KRL is fetched first so sshd never
      sees a missing file) through a drop-in in `sshd_config.d`;
    - adds a systemd timer for the KRL;
    - runs `sshd -t` before reloading;
    - never removes existing authentication methods.
  - `--ssh-host-token T`: issues the host certificate, sets `HostCertificate` and adds a
    renewal timer.
- `--uninstall` reverts all of this. `windows.ps1` gets `-SshClient` (OpenSSH
  `ssh_known_hosts`).
- Web UI: an **SSH** page (certificates, revoke, CA keys, sign a pasted public key) and the
  `/device` approval page.
- Docs and skill: a new `ssh.md` topic in `templates/skill/`, registered in `TOPICS`
  (`public.rs:80-101`).

### e2e (section 11)

- `ssh-keygen -L` on the issued user and host certificates.
- An `openssh-server` container accepts a user certificate, and refuses it after revocation
  and a KRL refresh.
- The device flow is approved through the web forms using the existing csrf helpers
  (`e2e.sh:356-358`).
- Principals outside the user's teams are refused, `*` tokens can't issue SSH certificates,
  and `linux.sh --ssh-server` runs inside Debian.

---

## Post-quantum (planned 2026-12-04)

Prompted by NSA's advisory "Immediate Actions to Push Toward Post-Quantum" (PP-26-4956, 2 Dec
2026) and the joint NSA/CISA/ONCD statement.

- **What the advisory says:**
  - It is aimed at National Security Systems. It brings no new algorithms or dates.
  - CNSA 2.0 stays ML-KEM-1024, ML-DSA-87, LMS/XMSS for firmware, AES-256 and SHA-384/512.
  - From 1 Jan 2027, new NSS acquisitions must use it. Legacy systems are phased out by about 2030–2031.
  - The AI-assisted lattice papers it cites break nothing in use; NSA says they are "not an
    immediate and widespread threat".
- **Why key exchange comes first:** recorded traffic can be decrypted later (harvest now, decrypt
  later). A forged signature needs a quantum computer at signing time.
- **Where Notario stands:**
  - **Root and intermediate:** ECDSA P-384 with SHA-384 (CNSA 1.0).
  - **Leaf certificates:** P-256 for TLS, RSA-3072 for code signing.
  - **Key sealing:** AES-256-GCM.
  - **SSH CA:** Ed25519 or ECDSA. OpenSSH 10 already defaults to `mlkem768x25519-sha256` key
    exchange, and ML-DSA for SSH is still only Internet-Drafts.
  - **Gap:** rustls uses the `ring` provider (`notario-server/src/main.rs:371` and the
    `Cargo.toml` features), which has no ML-KEM. So the listener, CLI, scanner, SMTP and audit
    forwarding never negotiate hybrid key exchange.
- **ML-DSA certificates:**
  - **Libraries:** rcgen 0.14.10 has `PKCS_ML_DSA_44/65/87` with `aws_lc_rs`. rustls ≥ 0.23.44
    with aws-lc-rs verifies ML-DSA, and webpki 0.103 has `aws-lc-rs-unstable`.
  - **Clients:** Chrome 150+ accepts ML-DSA in private PKI. Chrome won't put ML-DSA X.509 in its
    public store (Merkle Tree Certificates instead). Firefox, Windows Schannel, macOS, Java and
    appliances are unconfirmed.
  - **Conclusion:** an ML-DSA-only hierarchy would break most clients today.
- **PQ-1 (next after the 0.5.0 release):**
  1. **Switch to aws-lc-rs.** Move rustls, tokio-rustls, axum-server, reqwest, lettre, rcgen and
     webpki to `aws-lc-rs`, keeping rustls `prefer-post-quantum`, and drop `ring` unless something
     still needs it. Costs:
     - aws-lc-sys needs cmake, and NASM for the Windows cross-build;
     - the Dockerfile builder stage;
     - `deny.toml` licences;
     - CI.
  2. **Scanner:** record the negotiated key-exchange group per endpoint (a migration plus a column
     on the Endpoints page), as an inventory of which services are post-quantum.
  3. **`docs/post-quantum.md`:**
     - what is covered;
     - hybrid key exchange for the services using Notario certificates (nginx/OpenSSL 3.5
       `ssl_ecdh_curve X25519MLKEM768:X25519`, Caddy/Traefik defaults, OpenSSH ≥ 10);
     - why the CA stays ECDSA for now.
  4. **Verification:**
     - `openssl s_client -groups X25519MLKEM768` (OpenSSL ≥ 3.5) negotiates the hybrid group, and
       an e2e check asserts it;
     - classical-only clients still connect;
     - the Docker image and the Windows CLI cross-build work;
     - `cargo deny` is green.
- **PQ-2 (conditional):**
  - `notario root init --key-type ml-dsa-87` and an ML-DSA-65/87 intermediate, run alongside the
    ECDSA hierarchy and chosen per certificate.
  - It touches the database (two intermediates), CRLs, scanner chain checks, installers trusting
    two roots, and fuzzing.
  - Software keys only: PKCS#11 tokens rarely do ML-DSA.
  - Composite certificates are out: rcgen and rustls don't support them.
  - Wait until Firefox, Windows and OpenSSL clients are confirmed.
- **Out of scope for now:**
  - ML-DSA for SSH;
  - ML-DSA for Authenticode: check Microsoft's support when 0.7.0 is planned.

## 0.7.0: code-signing service and timestamp authority

### 1. Managed signing keys

- Migration `0015_signing.sql` adds `signing_keys`:
  - `id, name, team_id, cert_serial, key_ref, backend, require_approval, created_by`;
  - `key_ref` is a vault-sealed PKCS#8 or a PKCS#11 label.
- Created with `notario-server signing-key create NAME --team T [--pkcs11] [--approval]` or in
  the web UI. This generates the key and issues a `code-signing` certificate (`ca.rs:274`).
- `certificates.exportable = 0` makes `key_pem`, `pfx` and `bundle_zip`
  (`signer.rs:296-319`) refuse. Existing downloadable code-signing certificates are unchanged.

### 2. Signing API

- `POST /api/v1/sign {key, digest_alg: sha256|sha384, digest: b64, file_name, reason}`.
- Without approval it returns `{signature}` immediately (RSA PKCS#1 v1.5 or ECDSA over the
  pre-hashed digest).
- With approval it returns 202 `{request_id}`. Then `GET /api/v1/sign/{id}`.
  - The request waits in `sign_requests` for a team admin or administrator.
  - Four-eyes: the requester can't approve their own request.
  - Requests expire after 1 h.
- Scope `sign` (team admin and above; explicit on tokens). The token's or team's grant must
  include the key.
- Audit `sign.request`, `sign.approve`, `sign.deny` and `sign.issue`, with the digest and file
  name. Metrics count signatures.

### 3. Client side

- `notario sign digest --key K --in f.dig --out f.dig.signed` uses the signtool
  `/dg` → external sign → `/di` format.
- On Windows, `notario sign file X.exe|.msi|.ps1 --key K` runs:
  1. `signtool /dg` with the certificate from `GET /api/v1/sign/keys/{k}/cert`;
  2. the signing call;
  3. `signtool /di`;
  4. `signtool timestamp /tr https://ca/tsa /td sha256`.
- **The `.dig`/`.signed` format was checked on 2026-12-07** on the archolos win11 VM.
  - **Setup:**
    - signtool 10.0.28000 from the NuGet package `Microsoft.Windows.SDK.BuildTools`: only `signtool.exe` and `mssign32.dll`, in a temp dir, with nothing installed;
    - a Notario `code-signing` certificate, RSA-3072.
  - **`signtool sign /fd sha256 /f leaf.cer /dg DIR file…`** writes two files per input:
    - `file.dig`: base64 with no newline (44 characters) of the 32-byte **SHA-256 of the CMS signed attributes**. These are the `[0]` authenticatedAttributes re-tagged as a SET (0x31), the standard CMS signing input. The attributes are SpcSpOpusInfo, contentType = SpcIndirectDataContext, SpcStatementType = individual, and messageDigest.
    - `file.p7u`: the unsigned PKCS#7. It contains only the leaf certificate, and the same digest sits as a placeholder in the SignerInfo signature field.
  - **The server signs** with RSA PKCS#1 v1.5 over the pre-hashed digest, which is `openssl pkeyutl -sign -pkeyopt digest:sha256` on the decoded `.dig`. That is `CaKey::sign` with a prehash; no CMS on the server.
  - **`file.dig.signed`:** the raw signature, base64 with no newline, in the same directory.
  - **`signtool sign /di DIR file…`** embeds it.
  - **Verified:** `signtool verify /pa` gives "Successfully verified" for a `.exe` and a `.ps1`, and `Get-AuthenticodeSignature` says `Valid`. This needed the root in LocalMachine\Root and the intermediate in LocalMachine\CA, because `/dg` doesn't include the chain. A real deployment trusts the root through the installers anyway.
  - **Gotchas:**
    - CurrentUser\Root import pops a confirmation dialog, so it hangs over SSH;
    - `signtool verify` has no `/ac` option.
  - **Not tested yet:** `.msi`, ECDSA keys, and `signtool timestamp /tr` (needs the TSA, slice 1).
- Integrate with signtool-rs and the battleguard xtask later (separate repositories).

### 4. RFC 3161 TSA

- `POST /tsa` (`application/timestamp-query`) is public on HTTP and HTTPS.
- A new `Profile::Timestamping`: critical EKU `timeStamping`, digitalSignature, 5 years.
- The TSA key is created by `notario-server tsa init` (file or PKCS#11), its certificate is
  issued by the intermediate, and a rotation warning appears in the jobs.
- TSTInfo and CMS SignedData are built with the `cms`, `x509-cert` and `der` crates, which are
  already in the lockfile through p12-keystore.
  - `cms` 0.3 is a release candidate. Pin it, and fall back to hand-built `der` 0.8 structures
    if it causes trouble.
- Supported: SHA-256/384/512 message imprints, the nonce and certReq. Policy OID comes from
  config. Accuracy is 1 s.
- Request parsing is size-bounded and fuzzed (`cargo fuzz` target `tsa_request`).

### e2e (section 12)

- `openssl ts -query | curl /tsa | openssl ts -verify` against the chain.
- Sign a digest and verify it with `openssl pkeyutl` against the certificate.
- Approval flow: pending, self-approval refused, approved by a second user, returns the
  signature.
- Downloading a managed key is refused.
- Manual check on win11-vm: sign an MSI with `notario sign file`, then `signtool verify /pa /tw`.

---

## 0.8.0: revocation and trust (planned 2026-12-10)

Chosen after 0.7.0 over lifecycle (ARI, `notario agent`), protocol (tls-alpn-01, EST/SCEP) and
signing work. The gaps: revocation is CRL-only, with no Issuing Distribution Point and no
invalidity date. Certificates from other CAs are only the scanner's last observation. And the
audit table can be edited without trace.

### 1. CRL hygiene

- The intermediate's CRL gets an Issuing Distribution Point with `onlyContainsUserCerts`.
  - Its URIs are the current CRL URL plus every other CDP URI found in active certificates, up
    to 8.
  - Certificates issued under an older host name (the `myrtana.local` → `myrtana.internal`
    move) still match the IDP, as RFC 5280 §6.3.3 requires.
  - The root CRL (`notario root crl`) stays without an IDP.
- Revocation takes an optional `compromised_at`, only with `keyCompromise`. It is stored in
  `certificates.invalidity_at` (migration `0017_revocation`) and written as the CRL entry's
  invalidityDate.
  - It goes through the API (`compromised_at`, RFC 3339), the web form and
    `notario revoke --compromised-at`.

### 2. OCSP responder (RFC 6960)

- `POST /ocsp` and `GET /ocsp/{base64}`, public on HTTP and HTTPS, 4 KiB bodies, 503 before
  `notario-server ocsp init`.
- **Delegated responder certificate:** `Profile::OcspSigning`, kept out of `Profile::ALL`, with
  the critical EKU OCSPSigning and `id-pkix-ocsp-nocheck`. Its key follows the intermediate
  (sealed with AAD `notario:ocsp`, or the token), as the TSA's does.
- **`notario-core/src/ocsp.rs`:** `der` 0.8 structures and strict DER (the request must
  re-encode to its input bytes).
  - CertID is matched against the intermediate (SHA-1 and SHA-256).
  - Status is good, revoked or unknown, with the nonce echoed and at most 10 requests.
- **Responses:** cached per serial for `[ocsp] validity_hours` (4). Revocation invalidates the
  entry. Signing runs in `spawn_blocking` behind a concurrency limit.
- **AIA:** gains the OCSP URI (HTTP base) when `[ocsp] enabled`, for new certificates only.
- **Scanner:** records whether an endpoint staples OCSP (`endpoints.ocsp_stapled`).
- **Metrics, audit and fuzzing:** `notario_ocsp_responses_total{status}`, audit `ocsp.init`,
  and the fuzz target `ocsp_request`.
- **Tests:** `openssl ocsp` in e2e (good, revoked, unknown, nonce), plus the SoftHSM variant.
  Check `certutil -verify -urlfetch` on the win11 VM.
- **Docs:** `docs/revocation.md`.

### 3. Inventory of certificates from other CAs

- **Migration `0019_external_certs`:** `external_certs` (sha256, DER, subject, issuer, SANs,
  not_after, source scan|import, team, muted, note, first/last seen), plus
  `external_cert_endpoints`.
- **Sources:**
  - the scanner's `Foreign` results, with the owning team found by name matching;
  - a PEM import on the web page **External**, `POST /api/v1/external`, and
    `notario external import`.
- **Notifications:** the daily digest gets a section for expiring external certificates.
- **Audit and metrics:** audit `external.*`, and a gauge
  `notario_external_certificates_expiring{days}`.

### 4. Tamper-evident audit log

- **Migration `0020_audit_chain`:**
  - `audit_events.hash` = SHA-256(previous hash ‖ canonical row);
  - `audit_chain` keeps the anchor so retention purges don't break the chain;
  - `audit_checkpoints` holds the head hash timestamped by Notario's own TSA every hour.
- **Writers:** serialized in the server with a mutex, and in the CLI with `BEGIN IMMEDIATE`.
  Rows from before 0.8.0 are backfilled at startup.
- **SIEM:** checkpoints are forwarded as `audit.checkpoint`, so the SIEM holds outside anchors.
- **Verification:** `notario-server audit verify` walks the chain and the checkpoint tokens. A
  daily job sets the gauge `notario_audit_chain_ok`, and the Audit page shows the result.
- **usiem follow-up:** alert when checkpoints stop or the head goes backwards.

---

## Critical files

- `crates/notario-core/src/{ca.rs,keys.rs,profiles.rs}`, plus the new `signing.rs` and
  `ssh_krl.rs`.
- `crates/notario-server/src/`:
  - `{main.rs,state.rs,signer.rs,jobs.rs,audit.rs,scope.rs,authz.rs,config.rs,public.rs}`;
  - `api/mod.rs` and `web/mod.rs`;
  - new `metrics.rs`, `forward.rs`, `totp.rs`, `ssh.rs`, `device.rs`, `codesign.rs`,
    `tsa.rs`.
- Migrations `0010_audit_forward`, `0011_mfa`, `0012_cli_sessions`, `0013_ssh`, `0014_endpoint_kx`, `0015_signing`.
- `crates/notario/src/{main.rs,client.rs}`, plus the new `ssh.rs` and `sign.rs`.
- `templates/install/{linux.sh,windows.ps1}`, `templates/skill/*.md` and `templates/web/*`.
- `scripts/e2e.sh`, `deny.toml` (only if a new license appears), `Dockerfile` (SoftHSM for
  tests, the pkcs11 feature).

## Verification, per release

1. `cargo fmt --check && cargo clippy --workspace --all-features -- -D warnings &&
   cargo test --workspace && cargo deny check`.
2. `scripts/e2e.sh /mnt/data/...` on a fresh work dir with the new section green (and earlier
   sections unchanged).
3. An upgrade test:
   - copy the khorinis backup (`~gorn/backups/...`) into a local Docker run of the new image;
   - check that migrations apply;
   - check that existing tokens, EAB keys, OIDC login and edge ACME renewal still work;
   - check that `*` tokens did not gain new scopes.
4. Only when asked: release with the `release` skill and deploy to khorinis with
   `homelab-deploy`, taking a pre-upgrade backup first.
