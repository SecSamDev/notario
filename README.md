# Notario

Notario (Spanish for *notary*) is a small, self-hosted certificate authority for a homelab, written in Rust.
It has not been independently audited: read [Security notes](#security-notes) and
[SECURITY.md](SECURITY.md) before relying on it.

- **Offline root CA.** Every laptop and PC trusts it. Its key never touches the network.
- **Online intermediate CA** on a central server. It signs:
  - TLS server certificates: the firewall, web apps, NAS, Proxmox, …
  - TLS client certificates (mTLS).
  - Code-signing certificates for EXEs, MSIs and PowerShell scripts.
- **Web UI.** Issue, download (PEM, ZIP, PFX), renew and revoke certificates, and manage API
  tokens and ACME keys.
- **REST API** and the **`notario` CLI** for scripts and CI, with **scoped API tokens**: limit a
  token to some actions (`read`, `issue`, `revoke`, `keys`, `audit`), profiles, names such as
  `*.k8s.lan`, a maximum validity and an expiry date.
- **Single sign-on (OIDC)** for the web UI, e.g. through Authelia or Keycloak: accounts are
  created at first login, the administrator flag follows a group, and local passwords stay for
  break-glass. See [Single sign-on](#single-sign-on-oidc).
- **Two-factor login (TOTP)** for local accounts: a code from an authenticator app after the
  password, with one-time recovery codes. See [Two-factor login](#two-factor-login-totp).
- **Users, teams and roles.** Teams own the certificates for their names (`*.payments.lan`,
  `10.20.0.0/16`); members are viewers, operators or team admins. Team tokens and team ACME keys
  can never do more than their team. See [Users and teams](#users-and-teams).
- **Expiry notifications.** A daily digest by email or webhook (JSON, Slack, Microsoft Teams) to
  the team that owns each expiring certificate or failing endpoint.
- **Audit log.** Issuance, renewal, revocation, key and PFX downloads, logins, users, teams,
  tokens, EAB keys and ACME accounts, with actor and client IP. In the web UI (**Audit**, and a history on each
  certificate), at `GET /api/v1/audit` and with `notario audit`. It can also be
  [forwarded to a SIEM](#forwarding-the-audit-log-to-a-siem) as syslog over TLS.
- **Endpoint scanner.** Connects to every name of the active TLS server certificates (plus
  `host:port` entries you add) and reports what each one really serves: `outdated` when a renewed
  certificate was never deployed, `foreign` for another CA's certificate, expiring, revoked,
  name mismatches, unreachable hosts and missing intermediates.
- **ACME server** (RFC 8555, http-01 + dns-01, External Account Binding). Caddy, Traefik,
  certbot, acme.sh, lego, cert-manager and OPNsense renew on their own.
- **Trust installers** for Linux and Windows, served by the server with the root fingerprint
  pinned.
- **Documentation pages** and a downloadable **Claude Code skill** (`/skill/notario.zip`),
  generated from the same Markdown and filled in with this server's URLs and fingerprints.

```
 offline machine / USB                  central server (ca.lan)                    clients
┌─────────────────────────┐ int.csr ┌──────────────────────────────────────┐
│ notario root init       │◄────────│ notario-server init  (int key + CSR) │ :80  /ca/*.crt  /crl/*.crl
│ notario root sign-int.. │────────►│ notario-server import-intermediate   │      /install/linux.sh|windows.ps1
│ root.key (encrypted)    │ int.crt │ web UI │ REST API │ ACME │ CRL       │ :443 /  /api/v1  /acme/directory
└─────────────────────────┘         └──────────────────────────────────────┘      /docs  /skill/notario.zip
```

## Crates

| Crate | What |
|---|---|
| `crates/notario-core` | PKI engine: keys, profiles, issuance, CSR parsing, CRLs, PKCS#12 (rcgen + ring) |
| `crates/notario-server` | `notario-server`: axum, SQLite, askama UI, REST API, ACME, installers, docs, skill |
| `crates/notario` | `notario` CLI: offline root operations, API client, `trust install` |

## Bootstrap

### 1. Build

```sh
cargo build --release
# binaries: target/release/{notario,notario-server}
```

### 2. Create the root, on an offline machine

Use a machine without network access, and keep the `root/` directory on an encrypted USB
stick (make two copies).

```sh
notario root init --dir ./root --cn "Homelab Root CA" --org Homelab
# asks for a passphrase (≥ 12 chars); writes root/root.key (encrypted) and root/root.crt
```

### 3. Initialise the server

```sh
notario-server --data-dir /var/lib/notario init --hostname ca.lan --extra-name 10.0.0.2
# prints the web UI admin password and writes intermediate.csr
```

Add `--encrypt-key` to protect the intermediate key with a passphrase. The server then reads
the passphrase from `NOTARIO_KEY_PASSPHRASE`, `NOTARIO_KEY_PASSPHRASE_FILE` or the systemd
credential `notario-key-passphrase`. Or keep the key on a hardware token: see
[Keys on a hardware token](#keys-on-a-hardware-token-pkcs11).

### 4. Sign the intermediate, on the offline machine

```sh
notario root sign-intermediate --dir ./root --csr intermediate.csr --out intermediate.crt
# optional name constraints: --permit-dns lan --permit-dns internal --permit-ip 10.0.0.0/8
```

### 5. Import it and start the server

```sh
notario-server --data-dir /var/lib/notario import-intermediate --cert intermediate.crt --root root.crt
notario-server --data-dir /var/lib/notario serve
```

The server issues its own HTTPS certificate for `ca.lan` (+ extra names) and renews it.
Point DNS for `ca.lan` at the server.

### 6. Trust the root on every machine

```sh
curl -fsSL http://ca.lan/install/linux.sh | sudo sh            # Linux
irm http://ca.lan/install/windows.ps1 | iex                     # Windows, elevated PowerShell
```

To install the `notario` CLI as well, add `--cli` (Linux, into `/usr/local/bin`) or `-Cli`
(Windows, into `C:\Program Files\notario` and the `PATH`):

```sh
curl -fsSL http://ca.lan/install/linux.sh | sudo sh -s -- --cli
& ([scriptblock]::Create((irm http://ca.lan/install/windows.ps1))) -Cli
```

The CLI is downloaded over HTTPS, checked against the root the script just verified. The server
must offer it at `/downloads` (the Docker image does).

These scripts are fetched over plain HTTP because nothing is trusted yet. They refuse a root
whose fingerprint differs from the one built into the script. For extra safety, compare the
fingerprint against `notario-server status` on the server. The `/install` page also has
manual downloads and the uninstall commands.

### 7. Get certificates

- **Web UI:** `https://ca.lan/certs/new`.
- **CLI:**
  ```sh
  notario login --server https://ca.lan --web       # approve in the browser (see below)
  notario login --server https://ca.lan --token notario_…        # or: a token from the "API tokens" page
  notario issue wiki.lan --san 10.0.0.5 --out ./certs
  notario issue "Homelab Code Signing" --profile code-signing --org Homelab --pfx-password … --out ./signing
  ```
- **ACME:** create an EAB key on the ACME page and use `https://ca.lan/acme/directory`. Recipes
  for Caddy, Traefik, certbot, acme.sh, lego, OPNsense, pfSense and cert-manager are at
  `https://ca.lan/docs/acme`.
- **Claude Code skill:**
  ```sh
  curl -fsSL http://ca.lan/skill/notario.zip -o /tmp/s.zip && unzip -o /tmp/s.zip -d ~/.claude/skills/
  ```

## Deployment

### Docker

```sh
mkdir -p deploy/data && sudo chown 10001 deploy/data
docker compose -f deploy/docker-compose.yml run --rm notario init --hostname ca.lan
# sign deploy/data/intermediate.csr offline, copy intermediate.crt + root.crt into deploy/data/, then:
docker compose -f deploy/docker-compose.yml run --rm notario import-intermediate \
  --cert /var/lib/notario/intermediate.crt --root /var/lib/notario/root.crt
docker compose -f deploy/docker-compose.yml up -d
```

The image also contains `notario` for Linux and Windows. They are offered at
`https://ca.lan/install` → Tools, and the installers' `--cli` / `-Cli` install them.

### systemd

`deploy/notario-server.service` runs as an unprivileged `notario` user with
`CAP_NET_BIND_SERVICE` and a strict sandbox.

## Keys on a hardware token (PKCS#11)

The intermediate key can live on a PKCS#11 token instead of in `intermediate.key`: a YubiKey
(`libykcs11`), a TPM (`libtpm2_pkcs11`), an HSM, or SoftHSM2 for testing. The key is generated
on the token as sensitive and non-extractable. Notario only asks the token to sign, so a
stolen data directory or backup can't issue certificates.

```sh
printf '%s\n' "$PIN" > /etc/notario/pkcs11-pin && chmod 600 /etc/notario/pkcs11-pin
notario-server --data-dir /var/lib/notario init --hostname ca.lan \
  --pkcs11-module /usr/lib/x86_64-linux-gnu/libykcs11.so --pkcs11-token "YubiKey PIV #12345678" \
  --pkcs11-pin-file /etc/notario/pkcs11-pin        # key label: --pkcs11-key-label (notario-intermediate)
# then sign intermediate.csr offline and import-intermediate as usual
```

`init` writes the choice to `config.toml`:

```toml
[keys.intermediate]
backend = "pkcs11"
module = "/usr/lib/x86_64-linux-gnu/libykcs11.so"
token_label = "YubiKey PIV #12345678"
key_label = "notario-intermediate"
pin_file = "/etc/notario/pkcs11-pin"     # or NOTARIO_PKCS11_PIN, NOTARIO_PKCS11_PIN_FILE, systemd credential notario-pkcs11-pin
```

- **Key types:** ECDSA P-256 and P-384 (default `--key-type ecdsa-p384`) and RSA ≥ 2048. Hashing
  is done by Notario; the token does plain `CKM_ECDSA` / `CKM_RSA_PKCS`, which every token supports.
- **Existing key pairs:** to use a key created with the token's own tools, set `key_label` to its
  label. Both halves must carry it, because the public key is read to build certificates.
- **Moving a running CA to a token** means a new intermediate. Follow the intermediate
  rotation steps under [Operations](#operations): `init --pkcs11-…` into a new data dir, sign it
  offline, then switch over. Clients don't notice, because they trust the root.
- **Backups** don't contain the key. `backup` says so. If you lose the token, you rotate the
  intermediate.
- **Docker:** pass the device and the module into the container, e.g. `devices: ["/dev/bus/usb"]`
  and a volume with the module. A YubiKey over PC/SC also needs `pcscd`, either on the host with
  its socket mounted, or in the container.
- If the token is unplugged, signing fails and the error says so. Each later signature looks
  the token up again by its label. If the module doesn't notice the token coming back, restart
  the server.

## SSH certificate authority

Notario 0.5 adds two SSH CAs: a **user CA** that servers trust for logins (`TrustedUserCAKeys`)
and a **host CA** that clients trust for server keys (`@cert-authority` in `known_hosts`).
Notario issues user and host certificates, revokes them and publishes a key revocation list
(KRL). People use `notario ssh login` or the **SSH** page in the web UI. Servers and clients
are set up with the installer's `--ssh-server`, `--ssh-host-token` and `--ssh-client` flags
(see [Servers](#servers-trust-users-honour-revocations)), and hosts renew their certificates
with `notario ssh host-cert --renew`.

- **Where the keys live:** they follow the intermediate.
  - With a file intermediate, they are Ed25519 keys in `ssh_user_ca.key` and
    `ssh_host_ca.key`, sealed with `master.key` (AES-256-GCM). Each file opens only in its
    own role.
  - With an intermediate on a PKCS#11 token, they are ECDSA P-256 keys on the same token,
    labelled `notario-ssh-user-ca` and `notario-ssh-host-ca`, and recorded as
    `[keys.ssh_user]` and `[keys.ssh_host]` in `config.toml`. The PIN is asked for once.
- **New installs:** `init` creates both CAs (`--no-ssh` skips them).
- **Existing installs:** run `notario-server ssh init` once, then restart the server. It
  creates only the missing CAs, and it never replaces an existing one.

  ```sh
  notario-server ssh init                       # follow the intermediate (file or token)
  notario-server ssh init --file                # sealed files even if the intermediate is on a token
  notario-server ssh init --key-type ecdsa-p384 # ed25519 (file default), ecdsa-p256 (token default), ecdsa-p384
  notario-server ssh init --only host --pkcs11-module … --pkcs11-token … --pkcs11-pin-file …
  ```

  Keys on a token are added to `config.toml` as new tables. The rest of the file, comments
  included, is left alone.
- **Public keys:** `http://<ca>/ssh/user_ca.pub` and `/ssh/host_ca.pub` (also over HTTPS).
  `notario-server status` prints their fingerprints.

### User certificates

People get them, not API tokens:

```sh
notario login --server https://ca.lan --web   # once; approve in the browser
notario ssh login                             # ~/.ssh/notario_ed25519 (created if missing) + -cert.pub
ssh -i ~/.ssh/notario_ed25519 deploy@web1.lan
notario ssh login --principal deploy --hours 2 --agent   # fewer names, shorter, into ssh-agent
notario ssh list                              # your certificates
notario ssh revoke <serial>
```

- `notario ssh login` logs in through the browser first when there is no valid session. It
  refuses to use a saved API token. `--key` certifies another key.
- The web UI's **SSH** page does the same for a pasted public key, lists the certificates you
  may see (with filters), revokes them, and shows the CA keys, the `known_hosts` line and the
  sshd snippet.
- Over the API: `POST /api/v1/ssh/user {"public_key": "…"}` with a session token.

- **Principals (login names):** your user name, plus the **SSH principals** of every team
  where you are an operator or admin. Administrators set them on the team
  (`notario-server team update payments --ssh-principals deploy,www-data`, or the team page);
  team admins can't. Global administrators follow the same rule, so a `root` login is always
  a visible, audited team setting. Ask for fewer with `"principals": ["deploy"]`.
- **Lifetime:** 16 hours by default; `"hours": N` up to `ssh.user_max_hours` (24).
- **Extensions:** `ssh.user_extensions` (pty, agent, port and X11 forwarding, user rc).
- **Key id:** `notario:<user>:<serial>`, which sshd logs with every login.

### Host certificates

Need the `ssh-host` scope: team operators and admins have it for the team's names, and API
tokens get it only when it is named (`*` does not include it).

```sh
notario-server token web-hosts --team payments --scope ssh-host   # or Tokens in the web UI
# on the host: certificates, HostCertificate drop-in, daily renewal (timer notario-host-cert)
curl -fsSL http://ca.lan/install/linux.sh | sudo sh -s -- --ssh-host-token notario_… --ssh-host-names web1.payments.lan
# or just the CLI, for any key:
NOTARIO_URL=https://ca.lan NOTARIO_TOKEN_FILE=/etc/notario/host-token \
  notario ssh host-cert --name web1.payments.lan            # every /etc/ssh/ssh_host_*_key.pub
notario ssh host-cert --renew                               # only when a third of the lifetime is left
```

- `host-cert` writes `<key>-cert.pub` next to each key, atomically. With `--renew` it keeps
  a certificate unless it is missing, for another key or other names, or has less than a third
  of its lifetime left; the names default to the current certificate's.
- `NOTARIO_CA_FILE` points the CLI at the root certificate for system jobs that never ran
  `notario login`; `NOTARIO_TOKEN_FILE` (or `--token-file`) keeps the token out of the
  process list.
- The installer stores the token in `/etc/notario/host-token` (0600) for the renewals: use a
  team token with only `ssh-host` and an expiry. It is visible in the process list while the
  installer runs.

All names must be allowed by one team (or token). The lifetime is 30 days by default, up to
`ssh.host_max_days` (90) and the team's maximum validity. Clients that have the
`/ssh/known_hosts` line then trust the host without a first-use prompt.

### Servers: trust users, honour revocations

```sh
curl -fsSL http://ca.lan/install/linux.sh | sudo sh -s -- --ssh-server   # add --ssh-host-token … for host certificates
curl -fsSL http://ca.lan/install/linux.sh | sudo sh -s -- --ssh-client   # clients: /etc/ssh/ssh_known_hosts
& ([scriptblock]::Create((irm http://ca.lan/install/windows.ps1))) -SshClient   # Windows clients
```

`--ssh-server`:

- checks the user CA against the fingerprint pinned in the script;
- downloads the KRL **before** writing `/etc/ssh/sshd_config.d/50-notario-users.conf`;
- runs `sshd -t` (and removes the drop-in again if it fails), checks with `sshd -T` that no
  earlier setting wins, and reloads sshd;
- refreshes the KRL every 15 minutes (systemd timer `notario-krl`, else `/etc/cron.d`). A
  failed download or an invalid file keeps the old KRL.

sshd_config must include `sshd_config.d/*.conf` (the default on current Debian, Ubuntu and
Fedora); the script never edits it. `--uninstall --ssh-server` removes every sshd piece, the
drop-ins first, and leaves `authorized_keys` alone; `--uninstall --ssh-client` removes the
`known_hosts` block. Without the installer:

```text
# /etc/ssh/sshd_config.d/notario.conf
TrustedUserCAKeys /etc/ssh/notario_user_ca.pub
RevokedKeys /etc/ssh/notario.krl
HostCertificate /etc/ssh/ssh_host_ed25519_key-cert.pub
# Optional: which certificate principals may log in as which account
# AuthorizedPrincipalsFile /etc/ssh/principals/%u
```

Fetch `http://ca.lan/ssh/krl` to `/etc/ssh/notario.krl` before reloading sshd, and again
regularly. sshd reads the file on every login. A missing or unreadable `RevokedKeys` file
refuses every key.

### Listing and revoking

- `GET /api/v1/ssh/certs` lists what you may see: your own user certificates, and host
  certificates for names you may read. `GET /api/v1/ssh/certs/{serial}` shows one.
- `POST /api/v1/ssh/certs/{serial}/revoke`: your own user certificates, host certificates
  for names you have `ssh-host` on, or anything for administrators. The KRL is rebuilt at
  once, and hourly so that expired certificates drop out of it.
- Audit: `ssh.user.issue`, `ssh.host.issue`, `ssh.revoke` (target `ssh:<serial>`), and
  refusals as `access.denied` or `token.denied`. Metrics:
  `notario_ssh_certificates_issued_total{kind}`, `notario_ssh_krl_revoked`,
  `notario_ssh_krl_version`.

## Users and teams

`notario-server init` creates the first user as an **administrator**. Administrators can do
everything. Everyone else sees and acts only on the certificates of their teams.

- **A team owns the certificates whose names all match its patterns**: the same rule as for
  scoped tokens. `*.payments.lan` covers every name below `payments.lan`, `pay-db.lan` one name,
  `10.20.0.0/16` a range of IPs. A team can also be limited to some profiles and a maximum
  validity.
- **Ownership is computed, not stored.** Changing a team's names moves its certificates with it,
  and certificates from before teams existed need no migration. Teams may overlap: a platform
  team with `*.corp` and a payments team with `*.payments.corp` both own `a.payments.corp`.
- A certificate whose names span two teams, or match none, is visible only to administrators
  (**Certificates → No team** lists them).

| Role | Within the team's names, profiles and validity | Can also |
|---|---|---|
| `viewer` | see certificates and download them (no keys) | – |
| `operator` | + issue, renew, revoke; read the team's audit log | gets the private key once, at issuance |
| `admin` (team admin) | + download stored keys and PFX files | manage members, team API tokens, team EAB keys, team notifications |
| administrator (`user set-admin`) | everything | users, teams and their names, global tokens and EAB keys, the full audit log, scanning all endpoints |

- **No self-escalation:** only administrators change a team's names, profiles and validity.
- **Roles are checked one team at a time, never merged.** A viewer in team A who is an operator
  in team B can't revoke A's certificates, and can't issue a certificate for names of A and B
  together.
- **Team tokens and team EAB keys** are limited by their own settings *and* by the team, on every
  call. Narrowing a team narrows its existing tokens and ACME accounts at once. A token or key
  can't be created wider than its team (`*.lan` for a `*.payments.lan` team is refused). A team
  token acts in the audit log as `token:<team>/<name>`.
- **Endpoints:** members see the endpoints whose host is in their team's names. Operators and
  team admins can add, scan, mute and delete them; scanning everything is for administrators.
- **Audit log:** operators and team admins see the events about their team's certificates,
  endpoints, members and credentials.
- The last enabled administrator can't be disabled or demoted. Disabling a user ends their
  sessions at once; role changes apply on the next request.

```sh
notario-server user add alice                      # prints a random password (or --password-stdin)
notario-server team create payments --names '*.payments.lan,10.20.0.0/16' --profile tls-server --max-days 90
notario-server team add-member payments alice --role admin
notario-server token ci --team payments --scope read,issue --names '*.ci.payments.lan'
notario-server eab traefik --team payments         # ACME accounts limited to the team's names
notario-server user list; notario-server team list
notario-server user disable alice; notario-server user set-admin bob [--off]
```

The same is available in the web UI under **Users** and **Teams**. **Upgrading:** users that
existed before teams become administrators, and existing tokens and EAB keys stay global, so
nothing changes until you create teams.

## Single sign-on (OIDC)

The web UI can log people in through an OpenID Connect provider (Authelia, Keycloak, …):
authorization code with PKCE, `state`, `nonce` and a browser-binding cookie. The REST API,
the CLI and ACME are not affected.

1. Register Notario at the provider as a **confidential** client: `client_secret_basic`, the
   authorization code grant only, scopes `openid profile email groups`, and the redirect URI
   `https://<hostname>/auth/callback`.
2. Put the client secret in a file only the server can read (or in
   `NOTARIO_OIDC_CLIENT_SECRET`) and configure it:

   ```toml
   [oidc]
   enabled = true
   issuer = "https://auth.example.lan"      # exactly as the provider publishes it
   client_id = "notario"
   client_secret_file = "/var/lib/notario/oidc-client-secret"
   admin_group = "notario-admins"            # these become administrators
   user_group = "notario-users"              # these may log in (admin_group may too)
   button_label = "Sign in with SSO"
   password_login = true                     # keep the break-glass password form
   # redirect_url = "https://ca.example.lan/auth/callback"   # default: https_url + /auth/callback
   # ca_file = "/etc/notario/idp-ca.pem"     # only if the provider's certificate is not from this CA
   ```
3. Restart the server. The login page shows the button.

How accounts work:

- **Matched by subject, never by name.** The first SSO login creates the account, keyed on the
  provider's `sub`, with the name from `preferred_username` and no usable password. Renaming the
  user at the provider changes nothing here.
- **A name that is already a local account is refused**, so nobody takes over `admin` by
  creating an `admin` at the provider. The error shows the subject. An administrator links the
  two on the server with `notario-server user link-oidc <name> <sub>`; the account keeps its
  password. `user unlink-oidc <name>` undoes it.
- **Roles:** membership of `admin_group` sets the administrator flag at every login (the last
  enabled administrator is never demoted). People in neither group are refused. Team
  memberships are managed in Notario as before. **Disabled** in Notario wins over the provider.
- **Break-glass:** keep at least one local administrator with a password (the one `init`
  created). The provider is contacted only when someone clicks the button, so Notario starts
  and keeps issuing certificates while it is down, including the provider's own certificate.
  `password_login = false` hides the form and refuses `POST /login`; turn it back on to recover.
- Logins are audited as `auth.login` with `method` `oidc` or `password`; accounts created by
  SSO as `user.create` with `source: oidc`.

## Two-factor login (TOTP)

Local accounts (those that log in with a password) can add a second factor: a 6-digit code
from an authenticator app such as Aegis, FreeOTP, Google Authenticator or 1Password (RFC 6238,
SHA-1, 30 seconds). Single sign-on logins don't ask for it; MFA there is up to the identity
provider.

- **Turn it on:** Settings → Two-factor login. Enter your password, scan the QR code (or type
  the key), and enter the code the app shows. Notario then shows **10 recovery codes once**.
  Each one works once instead of a code, for when the phone is lost. New ones can be made in
  Settings with a current code; that voids the old ones.
- **Logging in:** after the password, Notario asks for the code. You have 5 minutes and 5 tries;
  then the password has to be entered again. Wrong codes count toward the same rate limit as
  wrong passwords. A code is accepted only once, with one step (30 s) of clock drift either way.
- **Turn it off:** Settings, with the password and a code or recovery code.
- **Locked out:** an administrator uses **Reset 2FA** on the Users page, or on the server
  `notario-server user reset-mfa NAME`. Either ends the user's sessions; they log in with the
  password alone until they set it up again.
- **Administrators:** with

  ```toml
  [auth]
  require_mfa_for_admins = true
  ```

  an administrator who logs in with a password alone gets no administrator rights (only their
  team roles), and every page says so until they set up two-factor login in Settings. Single
  sign-on logins and API tokens are not affected.
- **Storage:** the TOTP key is encrypted with `master.key` and bound to its user; recovery
  codes are stored as SHA-256 hashes.
- **Audit:** `mfa.enroll`, `mfa.disable`, `mfa.reset`, `mfa.recovery_regenerate` and
  `mfa.recovery_used` (with how many codes are left). `auth.login` records `mfa: totp` or
  `mfa: recovery`, and a wrong code is a failed `auth.login` with `reason: mfa`.

## Logging in from the command line

`notario login --web` gives the CLI a short-lived session that acts as you, approved in the
browser. It works with every way you log in to the web UI (password, two-factor login, single
sign-on), so nobody has to make an API token for a person.

```sh
notario login --server https://ca.lan --web     # later: notario login --web
# Open this page in a browser, log in and approve the request:
#   https://ca.lan/device?code=BCDF-GHJK
notario whoami                                  # user, teams, when the session ends
notario logout                                  # ends the session on the server too
```

- **Approving:** the `/device` page shows the code, the address the request came from, the
  client's host name (as the client reports it) and the session's lifetime. Approve only if the
  terminal shows the same code and you started the login yourself. Codes are 8 letters, expire
  after 10 minutes and work once. After 10 wrong codes a user must wait 15 minutes.
- **What the session may do:** what you may do in the web UI, rebuilt on every call, so role
  changes apply at once. With `auth.require_mfa_for_admins`, a session approved from a
  password-only administrator login gets no administrator rights, as in the browser.
- **Lifetime:** 12 hours by default; `notario login --web --hours N` asks for less, and
  `auth.cli_session_hours` (1 to 720) sets the maximum.
- **Ending it:** `notario logout`, **End** under Settings → Command-line sessions, or anything
  that ends your web sessions: disabling the user, a password change or reset, a 2FA reset.
- **Audit:** `device.approve` and `device.deny` (by the web user), then `auth.login` with
  `method: device`. The session's actions are recorded as `cli:<user>`; `auth.logout` and
  `auth.cli_revoke` when it ends early.
- API tokens are still the right choice for machines and scripts.

## Notifications

Once a day, after `notify.hour_utc`, every active certificate that crosses one of
`notify.expiry_days` (30, 14, 7 and 1 by default) is announced to the team that owns it. So is
every endpoint that needs attention, unless muted. Each team gets one digest per channel:

- **Email** to the team's addresses, through `[notify.smtp]`.
- **A webhook:** `json` (`{event, team, certificates[], endpoints[]}`), `slack` (incoming
  webhook) or `teams` (an Adaptive Card for a Microsoft Teams Workflows webhook).

Team admins set the addresses and the webhook on the team page, where **Send test** checks them.
Administrators can also use `notario-server team notify payments --email ops@example.com
--webhook https://hooks.slack.com/services/… --kind slack`. Some rules:

- What no team owns goes to `notify.admin_emails` / `notify.admin_webhook`. With
  `admin_digest = "all"`, administrators get everything.
- **Most specific team:** with overlapping teams only the narrowest owner is told
  (`route = "all"` tells every owner).
- **Each threshold is sent once per team and channel.** A certificate first seen with 5 days
  left is announced once, for 7. Certificates that were renewed (or replaced by a later ACME
  certificate for the same names) are skipped.
- **Failures are retried.** A channel that fails is retried on the next run, and only for what
  it missed. Deliveries are audited as `notify.sent` / `notify.failed`.
- `notario-server notify run [--dry-run]` sends (or shows) what is due now, and
  `notario-server notify test [--team T]` sends a test message.

```toml
[notify]
enabled = true
admin_emails = ["pki-admins@example.com"]

[notify.smtp]
host = "smtp.example.com"        # port 587 + STARTTLS by default; tls = "tls" for 465, "none" for a local relay
username = "notario"
password_file = "/etc/notario/smtp-password"   # or NOTARIO_SMTP_PASSWORD
from = "Notario <notario@example.com>"
```

## Configuration (`<data-dir>/config.toml`)

| Key | Default | Meaning |
|---|---|---|
| `hostname` | – | Name clients use; also on the server's own certificate |
| `extra_names` | `[]` | Extra DNS names/IPs for the server certificate |
| `http_listen` / `https_listen` | `0.0.0.0:80` / `0.0.0.0:443` | Listeners |
| `http_url` / `https_url` | derived | Public base URLs (set when behind NAT or a reverse proxy) |
| `store_private_keys` | `true` | Keep server-generated keys (AES-256-GCM with `master.key`) for later download |
| `downloads_dir` | `$NOTARIO_DOWNLOADS_DIR` | Files offered at `/downloads` |
| `crl.validity_hours` / `crl.refresh_hours` | 168 / 24 | CRL lifetime and re-signing interval |
| `acme.enabled` | `true` | |
| `acme.require_eab` | `true` | Require External Account Binding keys from the web UI |
| `acme.allowed_suffixes` | `lan, internal, home.arpa, local` | Names ACME may issue for (`[]` = any) |
| `acme.allow_ip_identifiers` | `true` | Private/loopback IPs only |
| `acme.cert_days` | 90 | ACME certificate lifetime |
| `acme.dns_resolvers` | system | DNS servers for dns-01, e.g. `["10.0.0.1"]` or `["10.0.0.1:5353"]` |
| `keys.intermediate.backend` | `file` | `file` (`intermediate.key`) or `pkcs11`, with `module`, `token_label`, `key_label`, `pin_file`. See [Keys on a hardware token](#keys-on-a-hardware-token-pkcs11) |
| `keys.ssh_user.backend`, `keys.ssh_host.backend` | `file` | `file` (sealed `ssh_user_ca.key` / `ssh_host_ca.key`) or `pkcs11`, same fields. Written by `init` and `ssh init`. See [SSH certificate authority](#ssh-certificate-authority) |
| `metrics.enabled` / `listen` / `bearer_token_file` | `false` / `127.0.0.1:9469` / none | Prometheus metrics on a separate listener. See [Monitoring](#monitoring) |
| `proxy.https_proxy_protocol` | `false` | Require a PROXY protocol v1 header on HTTPS (TLS-passthrough proxy such as nginx `stream` with `proxy_protocol on`), so logs show the real client IP |
| `proxy.trusted` | `127.0.0.0/8, ::1` | Proxies allowed to send PROXY headers and whose `X-Real-IP`/`X-Forwarded-For` are used. Behind Docker port publishing add the bridge range, e.g. `172.16.0.0/12` |
| `auth.require_mfa_for_admins` | `false` | Administrator rights need a second factor on password logins. See [Two-factor login](#two-factor-login-totp) |
| `ssh.user_hours`, `ssh.user_max_hours` | `16`, `24` | Lifetime of SSH user certificates (default, maximum a request may ask for) |
| `ssh.host_days`, `ssh.host_max_days` | `30`, `90` | Lifetime of SSH host certificates |
| `ssh.user_extensions` | all five | Extensions in user certificates: `permit-pty`, `permit-agent-forwarding`, `permit-port-forwarding`, `permit-X11-forwarding`, `permit-user-rc` |
| `ssh.host_patterns` | from `acme.allowed_suffixes` | Host patterns of the `/ssh/known_hosts` line, e.g. `["*.lan", "10.0.*"]` |
| `auth.cli_session_hours` | `12` | Longest command-line session (`notario login --web`), 1 to 720. See [Logging in from the command line](#logging-in-from-the-command-line) |
| `audit.retention_days` | 365 | Audit events older than this are deleted (checked daily) |
| `audit.forward.*` | off | Send audit events to a SIEM as syslog over TLS. See [Forwarding the audit log to a SIEM](#forwarding-the-audit-log-to-a-siem) |
| `scanner.enabled` | `true` | Scheduled endpoint scans (the first one a minute after start). Manual scans from the web UI always work |
| `scanner.interval_hours` | 6 | How often every endpoint is scanned |
| `scanner.timeout_secs` | 5 | Connect and TLS handshake timeout, each |
| `scanner.concurrency` | 8 | Endpoints probed in parallel |
| `scanner.default_port` | 443 | Port for endpoints taken from certificate SANs |
| `notify.enabled` | `false` | Send the daily digest (`notario-server notify run` works either way) |
| `notify.expiry_days` | `[30, 14, 7, 1]` | Days before expiry at which certificates are announced |
| `notify.hour_utc` | 7 | Hour (UTC) after which the daily digest goes out |
| `notify.route` | `most_specific` | Overlapping teams: tell only the narrowest owner, or `all` |
| `notify.endpoints` | `true` | Also announce endpoints that need attention |
| `notify.admin_emails` / `notify.admin_webhook` | none | Where unowned items go; `admin_webhook_kind` = `json`, `slack` or `teams` |
| `notify.admin_digest` | `unowned` | `all` sends administrators everything |
| `notify.webhook_allowed_hosts` | Slack, Teams / Power Automate | Hosts team admins may point webhooks at (`*.example.com` allowed) |
| `notify.smtp.host` / `port` / `tls` / `username` / `password_file` / `from` | – / 587 / `starttls` | Outgoing mail. `tls` = `starttls`, `tls` or `none`. Our root is trusted, so an internal relay with a Notario certificate works |

## Certificate profiles

| Profile | Default key | Default / max days | Extensions |
|---|---|---|---|
| Root | P-384 | 20 years | CA, keyCertSign, cRLSign |
| Intermediate | P-384 | 5 years | CA pathlen 0; no EKU, no CDP; optional name constraints |
| `tls-server` | P-256 | 365 / 825 | serverAuth (+ clientAuth), SANs required, CDP + AIA |
| `tls-client` | P-256 | 365 / 825 | clientAuth |
| `code-signing` | RSA-3072 | 730 / 1095 | codeSigning |

825 days is Apple's limit for TLS certificates that chain to a user-installed root.

## Monitoring

Notario serves Prometheus metrics on its own plain-HTTP listener, off by default and never on
the public ports:

```toml
[metrics]
enabled = true
listen = "127.0.0.1:9469"                       # 0.0.0.0:9469 in Docker, with the port published
bearer_token_file = "/etc/notario/metrics-token" # optional; or NOTARIO_METRICS_TOKEN
```

```yaml
scrape_configs:
  - job_name: notario
    authorization: { credentials_file: /etc/prometheus/notario-token }
    static_configs: [{ targets: ["ca.lan:9469"] }]
```

| Metric | What |
|---|---|
| `notario_build_info{version,key_backend}` | Version, and whether the intermediate key is a `file` or on `pkcs11` |
| `notario_certificates{state}` | active, expiring (30 days), expired, revoked |
| `notario_certificates_expiring{days}` | Active certificates expiring within each `notify.expiry_days` |
| `notario_crl_next_update_timestamp_seconds`, `notario_crl_this_update_timestamp_seconds`, `notario_crl_number` | The current CRL |
| `notario_ca_not_after_timestamp_seconds{ca}` | Expiry of `root`, `intermediate` and the `server`'s own certificate |
| `notario_endpoints{status}` | Unmuted endpoints by last scan result (`pending` = not scanned yet) |
| `notario_endpoint_last_scan_timestamp_seconds` | Last endpoint scan |
| `notario_certificates_issued_total{kind,profile,source}` | Certificates signed since start |
| `notario_signing_duration_seconds{op}`, `notario_signing_errors_total{op}` | Signing latency and failures (`leaf`, `crl`). A slow or failing token shows here |
| `notario_audit_events_total{action,outcome}` | Every audit event: logins, refusals, revocations, `notify.failed`, … |
| `notario_acme_errors_total{type}` | ACME errors by RFC 8555 type |
| `notario_http_requests_total{area,code}` | Responses by area (`api`, `acme`, `web`, `public`) and status class |
| `notario_audit_forward_lag_events`, `notario_audit_forward_connected` | Audit events not yet sent to the SIEM, and whether the forwarder is connected (only with `[audit.forward]`) |
| `notario_audit_forward_sent_total`, `notario_audit_forward_errors_total{stage}` | Events sent to the SIEM, and failures (`connect`, `tls`, `write`, `db`) |

Gauges are read from the database at every scrape. Counters start at zero when the server
starts. Times are Unix timestamps, so alerts subtract `time()`:

```yaml
groups:
  - name: notario
    rules:
      - alert: NotarioCrlStale
        expr: notario_crl_next_update_timestamp_seconds - time() < 2 * 3600
      - alert: NotarioIntermediateExpiring
        expr: notario_ca_not_after_timestamp_seconds{ca="intermediate"} - time() < 180 * 86400
      - alert: NotarioEndpointProblems
        expr: sum(notario_endpoints{status!~"ok|pending"}) > 0
        for: 1h
      - alert: NotarioSigningErrors
        expr: increase(notario_signing_errors_total[15m]) > 0
      - alert: NotarioNotificationsFailing
        expr: increase(notario_audit_events_total{action="notify.failed"}[1d]) > 0
      - alert: NotarioAuditForwardStuck
        expr: notario_audit_forward_lag_events > 0
        for: 15m
```

## Forwarding the audit log to a SIEM

Notario can send every audit event to a SIEM as it happens, as RFC 5424 syslog over TLS with
octet counting (RFC 5425, usually port 6514). That includes events written by CLI commands.
A copy outside the CA host survives if the CA host is broken or compromised, and lets the
SIEM alert on refusals, revocations or logins.

```toml
[audit.forward]
enabled = true
target = "siem.lan:6514"
ca_file = "/etc/notario/siem-ca.pem"        # the receiver's CA, if Notario's root did not sign it
# server_name = "siem.lan"                  # name on the receiver's certificate; default: host of target
# client_cert_file = "/etc/notario/siem-client.pem"   # if the receiver requires a client certificate
# client_key_file  = "/etc/notario/siem-client.key"
# tls = false                               # plain TCP, for a relay on the same host only
```

Each event is one message: facility `log audit`, severity info (ok), notice (denied) or
warning (failed), APP-NAME `notario` and MSGID the action. The body is JSON with flat ECS
keys:

```
<110>1 2026-12-02T20:50:31Z ca.lan notario 1311046 cert.issue - {"@timestamp":"2026-12-02T20:50:31Z","event.action":"cert.issue","event.dataset":"notario.audit","event.id":"128","event.kind":"event","event.module":"notario","event.outcome":"success","host.name":"ca.lan","message":"cert.issue by token:e2e on 434c51cce698e0de9193f0848d43f0f1: ok","notario.actor":"token:e2e","notario.detail":{"cn":"fwd.lan","profile":"tls-server","source":"api"},"notario.outcome":"ok","notario.target":"434c51cce698e0de9193f0848d43f0f1","service.name":"notario","service.version":"0.4.0","source.ip":"127.0.0.1","user.name":"e2e"}
```

- **Nothing is lost while the SIEM is down.** The audit table is the outbox: the server sends
  the events after the last one written to the receiver, and retries with backoff (a single
  warning in the log). Delivery is at least once, so after a reconnect a few events may arrive
  twice; `event.id` tells them apart. Syslog has no acknowledgements, so a batch written just
  as the receiver crashes can be lost; the database stays the record.
- **The first start begins after the newest event**, so enabling it does not send the whole
  history. `notario-server audit forward-cursor` shows how many events are waiting;
  `--set 0` sends again everything still in the database (`--set N` from event N + 1).
- **usiemd:** enable `[syslog] tls = "0.0.0.0:6514"`, copy usiemd's `<data_dir>/tls/ca.pem` to
  `ca_file`, and use a target name that is in usiemd's `api.names`. If usiemd sets
  `tls_client_ca`, issue a client certificate with `usiemd node issue notario`. Rules can match
  `event.dataset:notario.audit`.
- **rsyslog / syslog-ng / other SIEMs:** any RFC 5425 receiver works (rsyslog `imtcp` with the
  `gtls` stream driver, syslog-ng `syslog(transport(tls))`).
- In Docker, mount `ca_file` (and the client certificate) into the container.

## Operations

- **Backup:** `notario-server backup --out ca-backup.tar.gz` writes the config, the
  intermediate key, `master.key`, the sealed SSH CA keys and a consistent database snapshot.
  Treat the file like the key. Keep the offline `root/` directory backed up separately. Keys
  on a PKCS#11 token are not in the backup, and `backup` lists them.
- **Reset the admin password:** `notario-server user set-password admin` (it ends that user's
  sessions). If the admin also lost their second factor: `notario-server user reset-mfa admin`.
  Users and teams: see [Users and teams](#users-and-teams).
- **Automation:** `notario-server token NAME` and `notario-server eab LABEL` print a new API token or
  EAB key. Restrict tokens with `--scope read,issue --names '*.k8s.lan' --profile tls-server
  --max-days 90 --expires 90d`, and bind them to a team with `--team payments`; `notario whoami`
  shows what a token may do.
- **Is everything deployed?** The **Endpoints** page (and `notario endpoints --problems`) lists hosts
  that serve an outdated, foreign, expiring or revoked certificate, or no intermediate. Add
  appliances on other ports (`proxmox.lan:8006`) by hand; mute entries you don't care about.
- **Intermediate rotation** (it lasts 5 years; the dashboard and logs warn from 180 days
  before expiry):
  1. Run `init` with a new data dir.
  2. Sign the new CSR offline.
  3. Import it and switch over.

  Clients don't change because they trust the root.
- **Compromised intermediate:**
  1. Revoke it offline with `notario root crl --revoke <serial> --number N`.
  2. Distribute the CRL.
  3. Bootstrap a new intermediate.
- **Logs:** `NOTARIO_LOG=debug notario-server serve` (logs go to stderr). Every request gets an
  access-log line with the client IP. Audit events (target `audit`) are logged as well as stored,
  and can be [forwarded to a SIEM](#forwarding-the-audit-log-to-a-siem).

## Security notes

- The root key is encrypted with PBKDF2-SHA256 (600k iterations) and AES-256-CBC as
  PKCS#8, readable by OpenSSL. It is only needed to sign or revoke intermediates.
- **The intermediate key and `master.key` live in the data dir**, mode 0600, which is 0700.
  Anyone who can read them can issue certificates that every client trusts. Name
  constraints (`--permit-dns`) limit the damage if they leak. With the key on a
  [PKCS#11 token](#keys-on-a-hardware-token-pkcs11), a copy of the data dir no longer signs. An
  attacker on the running server still can, while the token is plugged in and the PIN is
  readable.
- **Single sign-on:** only RS256 id_tokens are accepted (`none` and HMAC are refused), with
  `iss`, `aud`/`azp`, `exp`, `iat` and `nonce` checked; the userinfo `sub` must match.
  `state` is single-use, expires after 10 minutes and is bound to the browser that started the
  login. Answers from the provider are size-limited and redirects are not followed. The
  provider's TLS certificate must chain to this CA's root, the built-in roots or `oidc.ca_file`.
  MFA is the provider's job (Authelia: `authorization_policy: two_factor`).
- **Web UI:** argon2 passwords, HttpOnly + Secure + SameSite cookies, and per-session CSRF
  tokens. The API uses bearer tokens, stored hashed. Failed logins are rate limited per client
  IP (20, then one every 15 s) and per user name (10, then one a minute); the server answers
  `429` and audits the refusal.
- **Users and teams:** permissions are rebuilt from the database on every request, so disabling
  a user or changing a role takes effect at once. Certificates outside a user's teams answer
  `404`, so they can't be probed. Refusals are audited as `access.denied`, and team members'
  view of the audit log hides refusals about certificates outside their teams.
- **API tokens:** give each machine its own token with only the scopes and names it needs. A
  token restricted to `*.k8s.lan` can't see, renew, revoke or download anything else, and its
  name constraints are checked on the final certificate (CSR SANs and renewals included). Tokens
  created before scopes existed keep full access. Refusals are audited as `token.denied`. A team
  token is checked against its team on every call as well.
- **SSH certificates:** only administrators grant logins other than a user's own name (team
  SSH principals). User certificates go to people only; `*` tokens have neither SSH scope.
  Serials are random 63-bit numbers. sshd refuses every certificate if the KRL file is
  missing, so fetch it before pointing `RevokedKeys` at it.
- **Command-line sessions:** the device code the CLI polls with is 32 random bytes and only
  its hash is kept; the token is handed out once and stored hashed, in the same table as web
  sessions, so it ends with them. A CLI token is never accepted as a web cookie, nor a cookie
  as an API token. At most 5 logins wait per client address (1,000 in total). The approval page
  shows where the request came from, because a user code can be phished like a link.
- **Endpoint scanner:** it accepts any certificate when probing (it only reports what it sees)
  and connects only to names from issued certificates and entries an admin added.
- **ACME:** EAB is required by default, the server checks identifiers against
  `allowed_suffixes`, and IP identifiers must be private. Accounts registered with a team's EAB
  key are also limited to the team's names (`rejectedIdentifier` otherwise), and their
  certificates to the team's maximum validity. Deleting an EAB key or a team deactivates the
  accounts registered with it. Keep `require_eab = true` when you use teams: accounts without
  EAB are global.
- **Notifications:** team admins can only point webhooks at `notify.webhook_allowed_hosts`, since
  the server sends these requests from inside the network. Redirects are not followed, and
  webhook URLs (which often hold a secret) are shown only as scheme and host in logs and the
  audit log.
- **Not implemented yet:**
  - OCSP (revocation is via CRL).
  - The tls-alpn-01 challenge.
  - A built-in RFC 3161 timestamp server (use a public TSA when code signing).
  - Passkeys / WebAuthn (two-factor login is TOTP).

## Development

```sh
cargo test --workspace                 # unit + chain tests (webpki, CRL, PFX, JWS)
# PKCS#11 round trip against SoftHSM2 (skipped unless set):
#   NOTARIO_TEST_PKCS11_MODULE=…/libsofthsm2.so NOTARIO_TEST_PKCS11_TOKEN=… NOTARIO_TEST_PKCS11_PIN=… cargo test -p notario-core --features pkcs11
scripts/e2e.sh /tmp/notario-e2e           # full bootstrap + API + CLI + web + installers + ACME (lego in docker)
cargo deny check                       # licenses, RustSEC advisories, sources (deny.toml)
(cd fuzz && cargo +nightly fuzz run ssh_pubkey -- -max_total_time=120)   # also: ssh_cert
```

The SSH tests compare against the real `ssh-keygen` (`-L` for certificates, `-Q` for KRLs)
when it is on `PATH`.

`scripts/e2e.sh` runs:

- Real `openssl verify`, CRL checks and a TLS handshake.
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
- `scripts/acme_probe.py`:
  - Negative ACME cases: missing or wrong EAB, bad nonce, forged signatures, disallowed names,
    cross-account access.
  - A full dns-01 wildcard flow against a tiny built-in DNS responder.

## License

MIT, see [LICENSE](LICENSE).
