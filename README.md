# Notario

Notario (Spanish for *notary*) is a small, self-hosted certificate authority for a homelab, written in Rust.
It has not been independently audited: read the [security notes](docs/security.md) and
[SECURITY.md](SECURITY.md) before relying on it.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/dashboard-dark.png">
  <img alt="The Notario dashboard: certificate counts, the root and intermediate CA, endpoints needing attention and certificates expiring soon" src="docs/images/dashboard-light.png">
</picture>

- **Offline root CA.** Every laptop and PC trusts it. Its key never touches the network.
- **Online intermediate CA** on a central server. It signs:
  - TLS server certificates: the firewall, web apps, NAS, Proxmox, …
  - TLS client certificates (mTLS).
  - Code-signing certificates for EXEs, MSIs and PowerShell scripts.
- **SSH certificate authority.** Short-lived user certificates from `notario ssh login`, host
  certificates that renew themselves, and a revocation list that servers refresh. See
  [SSH](docs/ssh.md).
- **[Managed signing keys](docs/code-signing.md):** code-signing keys generated and kept on the
  server, sealed or on a PKCS#11 token. Their certificates never hand out the key.
- **[Revocation](docs/revocation.md):** a CRL, and an OCSP responder at `/ocsp` that new
  certificates name, so browsers and Windows see revocations within hours.
- **[Timestamp authority](docs/timestamping.md)** (RFC 3161) at `/tsa`, for `signtool /tr`,
  `osslsigncode -ts` and `openssl ts`. Its key is a sealed file or on a PKCS#11 token.
- **[Web UI](docs/web-ui.md).** Issue, download (PEM, ZIP, PFX), renew and revoke certificates,
  and manage API tokens and ACME keys.
- **REST API** and the **[`notario` CLI](docs/cli.md)** for scripts and CI, with **scoped API
  tokens**: limit a token to some actions (`read`, `issue`, `revoke`, `keys`, `audit`), profiles,
  names such as `*.k8s.lan`, a maximum validity and an expiry date. People log the CLI in through
  the browser instead.
- **Single sign-on (OIDC)** for the web UI, e.g. through Authelia or Keycloak: accounts are
  created at first login, the administrator flag follows a group, and local passwords stay for
  break-glass. See [Single sign-on](docs/sso.md).
- **Two-factor login (TOTP)** for local accounts: a code from an authenticator app after the
  password, with one-time recovery codes. See [Two-factor login](docs/two-factor.md).
- **Users, teams and roles.** Teams own the certificates for their names (`*.payments.lan`,
  `10.20.0.0/16`); members are viewers, operators or team admins. Team tokens and team ACME keys
  can never do more than their team. See [Users and teams](docs/users-and-teams.md).
- **Expiry notifications.** A daily digest by email or webhook (JSON, Slack, Microsoft Teams) to
  the team that owns each expiring certificate or failing endpoint. See
  [Notifications](docs/notifications.md).
- **Audit log.** Issuance, renewal, revocation, key and PFX downloads, logins, users, teams,
  tokens, EAB keys and ACME accounts, with actor and client IP. In the web UI (**Audit**, and a
  history on each certificate), at `GET /api/v1/audit` and with `notario audit`. It can also be
  [forwarded to a SIEM](docs/monitoring.md#forwarding-the-audit-log-to-a-siem) as syslog over TLS.
- **Endpoint scanner.** Connects to every name of the active TLS server certificates (plus
  `host:port` entries you add) and reports what each one really serves: `outdated` when a renewed
  certificate was never deployed, `foreign` for another CA's certificate, expiring, revoked,
  name mismatches, unreachable hosts and missing intermediates. It also records each endpoint's
  key exchange, so you can see which services are [post-quantum](docs/post-quantum.md).
- **ACME server** (RFC 8555, http-01 + dns-01, External Account Binding). Caddy, Traefik,
  certbot, acme.sh, lego, cert-manager and OPNsense renew on their own.
- **Trust installers** for Linux and Windows, served by the server with the root fingerprint
  pinned. They can also install the CLI and set up SSH servers and clients.
- **Operations:** [Prometheus metrics](docs/monitoring.md) on a separate listener,
  [backups](docs/operations.md), and the intermediate key on a
  [hardware token (PKCS#11)](docs/deployment.md#keys-on-a-hardware-token-pkcs11) if you want it
  off the disk.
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

<table>
  <tr>
    <td width="50%">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/cert-dark.png">
        <img alt="A certificate page with downloads, PFX export, renew, revoke and history" src="docs/images/cert-light.png">
      </picture>
    </td>
    <td width="50%">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/ssh-dark.png">
        <img alt="The SSH page with user and host certificate forms and the certificate list" src="docs/images/ssh-light.png">
      </picture>
    </td>
  </tr>
</table>

## Quickstart

```sh
cargo build --release                                   # target/release/{notario,notario-server}
notario root init --dir ./root --org Homelab            # on an offline machine; asks for a passphrase
notario-server --data-dir /var/lib/notario init --hostname ca.lan        # prints the admin password
notario root sign-intermediate --dir ./root --csr intermediate.csr --out intermediate.crt   # offline
notario-server --data-dir /var/lib/notario import-intermediate --cert intermediate.crt --root root.crt
notario-server --data-dir /var/lib/notario serve
curl -fsSL http://ca.lan/install/linux.sh | sudo sh     # on every machine: trust the root
```

Then open `https://ca.lan`. [Getting started](docs/getting-started.md) explains each step;
[Deployment](docs/deployment.md) has the Docker and systemd setups.

## Documentation

- **Using it:** [the web UI](docs/web-ui.md), [the CLI](docs/cli.md), [SSH](docs/ssh.md),
  [managed signing keys](docs/code-signing.md), [timestamps](docs/timestamping.md),
  [revocation](docs/revocation.md).
- **Running it:** [getting started](docs/getting-started.md), [deployment](docs/deployment.md),
  [configuration](docs/configuration.md), [users and teams](docs/users-and-teams.md),
  [single sign-on](docs/sso.md), [two-factor login](docs/two-factor.md),
  [notifications](docs/notifications.md), [monitoring](docs/monitoring.md),
  [operations](docs/operations.md), [security notes](docs/security.md).
- **Working on it:** [development](docs/development.md).
- **On a running server:** `https://<hostname>/docs` has the trust, ACME, code-signing, SSH and
  API guides with that server's URLs filled in.

## Crates

| Crate | What |
|---|---|
| `crates/notario-core` | PKI engine: keys, profiles, issuance, CSR parsing, CRLs, PKCS#12, SSH certificates and KRLs (rcgen + aws-lc-rs) |
| `crates/notario-server` | `notario-server`: axum, SQLite, askama UI, REST API, ACME, installers, docs, skill |
| `crates/notario` | `notario` CLI: offline root operations, API client, SSH, `trust install` |

## License

MIT, see [LICENSE](LICENSE).
