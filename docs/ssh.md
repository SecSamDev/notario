# SSH certificate authority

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

## User certificates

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

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/ssh-dark.png">
  <img alt="The SSH page: the user and host certificate forms, and the list of SSH certificates with their status" src="images/ssh-light.png">
</picture>


- **Principals (login names):** your user name, plus the **SSH principals** of every team
  where you are an operator or admin. Administrators set them on the team
  (`notario-server team update payments --ssh-principals deploy,www-data`, or the team page);
  team admins can't. Global administrators follow the same rule, so a `root` login is always
  a visible, audited team setting. Ask for fewer with `"principals": ["deploy"]`.
- **Lifetime:** 16 hours by default; `"hours": N` up to `ssh.user_max_hours` (24).
- **Extensions:** `ssh.user_extensions` (pty, agent, port and X11 forwarding, user rc).
- **Key id:** `notario:<user>:<serial>`, which sshd logs with every login.

## Host certificates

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

## Servers: trust users, honour revocations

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

## Listing and revoking

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/ssh-cert-dark.png">
  <img alt="One SSH certificate: principals, validity, key and CA fingerprints, download and revoke" src="images/ssh-cert-light.png">
</picture>

- `GET /api/v1/ssh/certs` lists what you may see: your own user certificates, and host
  certificates for names you may read. `GET /api/v1/ssh/certs/{serial}` shows one.
- `POST /api/v1/ssh/certs/{serial}/revoke`: your own user certificates, host certificates
  for names you have `ssh-host` on, or anything for administrators. The KRL is rebuilt at
  once, and hourly so that expired certificates drop out of it.
- Audit: `ssh.user.issue`, `ssh.host.issue`, `ssh.revoke` (target `ssh:<serial>`), and
  refusals as `access.denied` or `token.denied`. Metrics:
  `notario_ssh_certificates_issued_total{kind}`, `notario_ssh_krl_revoked`,
  `notario_ssh_krl_version`.
