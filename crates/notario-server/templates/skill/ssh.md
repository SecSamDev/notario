# SSH certificates

Notario runs two SSH certificate authorities:

| CA | Fingerprint | Trusted by |
|---|---|---|
| user CA | `{{ v.ssh_user_fp }}` | servers (`TrustedUserCAKeys`): people log in with a short-lived certificate instead of a key in `authorized_keys` |
| host CA | `{{ v.ssh_host_fp }}` | clients (`@cert-authority` in `known_hosts`): no first-use prompt, no "host key changed" after a reinstall |

Public files, no login needed: `{{ v.http_base }}/ssh/user_ca.pub`, `{{ v.http_base }}/ssh/host_ca.pub`,
`{{ v.http_base }}/ssh/known_hosts` (the `@cert-authority` line) and `{{ v.http_base }}/ssh/krl`
(revoked certificates, for sshd's `RevokedKeys`).

## Log in to servers (people)

```sh
notario login --server {{ v.https_base }} --web   # once; approve the code in the browser
notario ssh login                                   # key ~/.ssh/notario_ed25519 + its -cert.pub
ssh -i ~/.ssh/notario_ed25519 deploy@web1.lan
```

- `notario ssh login` creates `~/.ssh/notario_ed25519` if it is missing (`--key` uses another
  key), asks the server for a certificate and writes `<key>-cert.pub`, which `ssh` picks up by
  itself. `--agent` also loads both into ssh-agent until the certificate expires.
- The certificate lasts {{ v.ssh_user_hours }} hours (`--hours`, up to {{ v.ssh_user_max_hours }}). Run it again
  when it expires; the session from `notario login --web` lasts longer.
- **Login names (principals):** your user name, plus the SSH principals of every team where you
  are an operator or admin. Administrators set them on the team page. `--principal deploy` asks
  for fewer.
- Without the CLI: the web UI's **SSH** page signs a pasted public key, and lists and revokes
  your certificates.
- API tokens can't get user certificates: they are for people.

## Server setup (trust the user CA)

```sh
curl -fsSL {{ v.http_base }}/install/linux.sh | sudo sh -s -- --ssh-server
```

The installer checks the CA against the pinned fingerprint, downloads the revocation list (KRL)
**before** pointing sshd at it, writes `/etc/ssh/sshd_config.d/50-notario-users.conf`, checks it
with `sshd -t` (and removes it again if that fails), reloads sshd, and refreshes the KRL every
15 minutes (systemd timer `notario-krl`, else `/etc/cron.d`). A failed download keeps the old
KRL. `--uninstall --ssh-server` removes all of it.

- The login name must be one of the certificate's principals. To map principals to accounts
  differently, use `AuthorizedPrincipalsFile /etc/ssh/principals/%u`.
- Existing `authorized_keys` keep working; nothing is removed.
- sshd_config needs `Include /etc/ssh/sshd_config.d/*.conf` (the default on current Debian,
  Ubuntu and Fedora); the script never edits sshd_config itself.

Without the installer:

```sh
curl -fsS {{ v.http_base }}/ssh/user_ca.pub -o /etc/ssh/notario_user_ca.pub
curl -fsS {{ v.http_base }}/ssh/krl -o /etc/ssh/notario.krl        # BEFORE sshd points at it
cat > /etc/ssh/sshd_config.d/notario.conf <<'CONF'
TrustedUserCAKeys /etc/ssh/notario_user_ca.pub
RevokedKeys /etc/ssh/notario.krl
CONF
sshd -t && systemctl reload ssh     # or sshd
```

A missing or unreadable `RevokedKeys` file makes sshd refuse **every** key: fetch it first, and
refresh it regularly, keeping the old file when a download fails.

## Host certificates (servers prove who they are)

Needs the `ssh-host` scope: team operators and admins have it for the team's names; API tokens
only when it is named (`--scope ssh-host`; `*` does not include it). Valid {{ v.ssh_host_days }} days by default.

```sh
curl -fsSL {{ v.http_base }}/install/linux.sh | sudo sh -s -- --ssh-host-token notario_… --ssh-host-names web1.lan,10.0.0.5
```

This installs the CLI, certifies every `/etc/ssh/ssh_host_*_key.pub`, adds `HostCertificate`
lines in `/etc/ssh/sshd_config.d/50-notario-host.conf` and renews daily once a third of the
lifetime is left (timer `notario-host-cert`), reloading sshd only when a certificate changed.
The token stays in `/etc/notario/host-token` (0600): create a team token with only `ssh-host`
and an expiry for it. While the installer runs, the token is visible in the process list.

With the CLI (any machine, any key):

```sh
NOTARIO_TOKEN_FILE=/etc/notario/host-token NOTARIO_URL={{ v.https_base }} \
  notario ssh host-cert --name web1.lan --name 10.0.0.5     # writes /etc/ssh/ssh_host_*_key-cert.pub
notario ssh host-cert --renew                               # only when needed; keeps the names
```

`NOTARIO_CA_FILE` points the CLI at the root certificate when the user has not run `notario
login` (system jobs). Every name must be allowed by one team or token.

## Clients: trust host certificates

```sh
curl -fsSL {{ v.http_base }}/install/linux.sh | sudo sh -s -- --ssh-client          # /etc/ssh/ssh_known_hosts
& ([scriptblock]::Create((irm {{ v.http_base }}/install/windows.ps1))) -SshClient    # %ProgramData%\ssh\ssh_known_hosts
```

Or by hand: `curl -fsS {{ v.http_base }}/ssh/known_hosts >> ~/.ssh/known_hosts`.

## Revoke

`notario ssh revoke <serial>` (or the web page, or `POST /api/v1/ssh/certs/{serial}/revoke`).
The KRL at `/ssh/krl` lists it at once; servers refuse the certificate after their next KRL
download. People can revoke their own user certificates; host certificates need `ssh-host` for
their names; administrators can revoke anything. `notario ssh list` shows what you have.
