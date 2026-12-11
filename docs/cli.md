# The notario CLI

`notario` is one binary for Linux and Windows. It does three jobs:

- **The offline root:** `notario root …` on the air-gapped machine ([Getting started](getting-started.md)).
- **Talking to the server:** certificates, SSH certificates, endpoints and the audit log, as
  you or as an API token.
- **Trust:** `notario trust install` puts the root into this machine's trust store, like the
  installers do.

The installers put it in place with `--cli` (Linux, `/usr/local/bin`) or `-Cli` (Windows,
`C:\Program Files\notario` and the `PATH`). It is also on the server's **Install** page, under
Tools.

## Logging in

```sh
notario login --server https://ca.lan --web          # a person: approve in the browser
notario login --server https://ca.lan --token notario_…   # a machine: a token from "API tokens"
notario whoami                                        # who you are and what you may do
```

The first login shows the root's SHA-256 fingerprint and asks you to confirm it, or takes it
from `--fingerprint`. The root is then pinned, so the CLI talks to that CA only. Settings live
in `~/.config/notario/` (`%APPDATA%\notario` on Windows; `XDG_CONFIG_HOME` moves it): the
server, the token (mode 0600) and `root.crt`.

For scripts and system jobs, environment variables override the saved settings:

| Variable | Meaning |
|---|---|
| `NOTARIO_URL` | Server, e.g. `https://ca.lan` |
| `NOTARIO_TOKEN` | API token or session token |
| `NOTARIO_TOKEN_FILE` | File holding the token, so it stays out of the process list (warns if others can read it) |
| `NOTARIO_CA_FILE` | Root certificate to trust, for jobs that never ran `notario login` |

## Certificates

```sh
notario issue wiki.lan --san 10.0.0.5 --san wiki.internal --out ./certs   # key made on the server
notario issue "Homelab Code Signing" --profile code-signing --org Homelab --pfx-password … --out ./signing
notario sign-csr app.csr --out ./certs            # your own key: it never leaves this machine
notario list --status expiring                    # valid, active, expiring, expired, revoked; -q to search
notario show <serial>
notario fetch <serial> --out ./certs              # the certificate, and its key if the server stored it
notario renew <serial> --days 90
notario revoke <serial> --reason superseded
notario revoke <serial> --reason key-compromise --compromised-at 2026-12-01T08:00:00Z   # or 2d (ago)
```

`issue` writes `<name>.crt`, `<name>.fullchain.crt`, `chain.crt`, the key `<name>.key` (mode
0600) and, with `--pfx-password`, `<name>.pfx`. `--key-type` picks ECDSA P-256/P-384 or RSA; `--client-auth` adds TLS client
authentication to a server certificate. Everything is checked against your teams or the
token's scope, as in the web UI.

## Endpoints and audit

```sh
notario endpoints --problems                      # hosts serving an outdated, foreign or expiring certificate
notario external list --expiring 30               # certificates from other CAs: found by the scanner or imported
notario external import vpn.pem --note "renew in the vendor portal"
notario audit --since 24h --action cert.          # needs a token with the `audit` scope
notario audit --actor token:ci --json
```

## SSH

```sh
notario ssh login                                 # a user certificate for ~/.ssh/notario_ed25519
notario ssh list
notario ssh revoke <serial>
sudo notario ssh host-cert --name web1.lan        # host certificates for /etc/ssh/ssh_host_*_key.pub
```

See [SSH certificate authority](ssh.md).

## Code signing

```sh
notario sign file --key release setup.exe app.msi script.ps1   # Windows: signtool /dg, sign, /di, timestamp
notario sign digest --key release out/setup.exe.dig            # writes out/setup.exe.dig.signed
```

Needs a token or session with the `sign` scope for the key. See
[Managed signing keys](code-signing.md).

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

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/device-dark.png">
  <img alt="The /device page: the code, where the request came from, the client name, the session lifetime, and Approve and Deny buttons" src="images/device-light.png">
</picture>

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
