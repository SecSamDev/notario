# Development

```sh
scripts/ci.sh                          # what CI runs: fmt, clippy (all / no default features), tests, rustdoc, check-docs, cargo deny
cargo test --workspace                 # unit + chain tests (webpki, CRL, PFX, JWS)
# PKCS#11 round trip against SoftHSM2 (skipped unless set):
#   NOTARIO_TEST_PKCS11_MODULE=…/libsofthsm2.so NOTARIO_TEST_PKCS11_TOKEN=… NOTARIO_TEST_PKCS11_PIN=… cargo test -p notario-core --features pkcs11
scripts/e2e.sh /tmp/notario-e2e           # full bootstrap + API + CLI + web + installers + ACME (lego in docker)
cargo deny check                       # licenses, RustSEC advisories, sources (deny.toml)
(cd fuzz && cargo +nightly fuzz run ssh_pubkey -- -max_total_time=120)   # also: ssh_cert, ssh_cert_parse, tsa_request
```

GitHub Actions (`.github/workflows/ci.yml`) runs the same gate on every pull request, with tests
on Linux, Windows and macOS and lint pinned to Rust 1.97. `scripts/e2e.sh` needs Docker,
SoftHSM2 and lego, so it is run locally before each release.

The SSH tests compare against the real `ssh-keygen` (`-L` for certificates, `-Q` for KRLs)
when it is on `PATH`.

`scripts/e2e.sh` runs:

- Real `openssl verify`, CRL checks and a TLS handshake.
- `scripts/check-docs.py`: every link, image and anchor in the Markdown docs.
- Prometheus metrics: the token check, the counters after issuance and revocation, the
  CRL and CA gauges, and nothing served on the HTTPS listener.
- Audit log, scoped-token and endpoint-scanner checks (against `openssl s_server` serving
  current, renewed, chain-less, self-signed and no certificates).
- Users, teams and roles in the web UI and the API: team tokens, team admins, the team-scoped
  audit log, disabling users, the last-admin rule and login rate limiting.
- Notifications to a local webhook catcher and SMTP sink: dedupe, retry after a failure, and
  the SSRF guard.
- `linux.sh` inside a Debian container, with and without `--cli`, and its SSH flags inside an
  Ubuntu container: sshd drop-ins, a certificate login with host-key checking, the KRL refresh
  (including failed downloads), host-certificate renewal and the uninstall.
- `notario ssh host-cert` with a token file, `--renew`, and team sessions.
- lego issuing, renewing and revoking over ACME, and with a team EAB key (team names only,
  validity capped, account deactivated when the key is deleted).
- A second server whose intermediate key is on a SoftHSM2 token: init, import, its own HTTPS
  certificate, issuance, the CRL, both SSH CAs on the same token, and the backup warning
  (skipped without `softhsm2-util`).
- The SSH CAs: public keys checked with `ssh-keygen`, sealed key files, backup, and an
  install made with `init --no-ssh` that gets its CAs from `ssh init`.
- The SSH web page (issue from a pasted key, list, detail, download, revoke, a viewer's limits)
  and `notario ssh login/list/revoke`, including `--agent` with a throwaway ssh-agent.
- SSH certificates: user and host certificates read back by `ssh-keygen -L`, principals by
  role, refusals for `*` tokens and names outside the team, the KRL, `/ssh/known_hosts`, and
  a real `sshd` started as the test user that accepts the certificate and refuses it after
  revocation.
- `notario login --web` approved and denied through the web forms: what a team operator's and a
  viewer's sessions may do, the polling errors, logout, ending a session in Settings,
  disabling the user, and `require_mfa_for_admins`.
- The timestamp authority: `tsa init` and its refusals, the certificate's critical EKU,
  `openssl ts -query | curl /tsa | openssl ts -verify` over HTTP and HTTPS (SHA-256/384/512,
  with and without certReq, checked against the request), refusals (SHA-1, another policy, not
  a request, content type, size), metrics, the inventory entry, the API refusing the
  `timestamping` profile, the backup, `--replace`, and an ECDSA P-384 TSA key on the SoftHSM2
  token.
- Managed signing keys: `signing-key create/show/list/update/retire`, the API and web refusing
  `key.pem`, PFX and the key in the ZIP (while ordinary code-signing certificates still
  download), renewal moving the key to the new certificate, the Signing page as an admin, a team
  admin, a team viewer and an outsider, retiring (certificate revoked), the audit events, and a
  key on the SoftHSM2 token.
- `scripts/acme_probe.py`:
  - Negative ACME cases: missing or wrong EAB, bad nonce, forged signatures, disallowed names,
    cross-account access.
  - A full dns-01 wildcard flow against a tiny built-in DNS responder.

## Documentation and screenshots

```sh
python3 scripts/check-docs.py          # every relative link, image and #anchor in *.md and docs/ resolves
scripts/screenshots.sh                 # docs/images/*-{light,dark}.png (Docker; optipng if installed)
```

`scripts/screenshots.sh` starts a throwaway server in `/dev/shm` with made-up data (teams,
users, certificates, endpoints, tokens, SSH certificates), then captures every page in light and
dark mode with Playwright, from a pinned image (`mcr.microsoft.com/playwright/python`, with the
matching `playwright` package added once as `notario-screenshots:<version>`). Run it again after
changing the web UI and commit the images. Dates and serials differ on every run.

The guides embed each screenshot as a `<picture>`, so GitHub shows the one that matches the
reader's theme:

```html
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/ssh-dark.png">
  <img alt="What the page shows" src="images/ssh-light.png">
</picture>
```
