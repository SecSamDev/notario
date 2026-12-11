# Notario documentation

A running server also serves short guides at `https://<hostname>/docs`, filled in with its own
URLs and fingerprints: trusting the root, ACME client recipes (Caddy, Traefik, certbot,
acme.sh, lego, OPNsense, pfSense, cert-manager), code signing, SSH and the REST API. These pages
cover installing and running Notario.

## Using it

- [The web UI](web-ui.md): a tour of every page, with screenshots.
- [The notario CLI](cli.md): logging in, certificates, endpoints, the audit log and SSH.
- [SSH certificate authority](ssh.md): user and host certificates, setting up servers and
  clients, revocation.
- [Managed signing keys](code-signing.md): code-signing keys that stay on the server (sealed or
  on a PKCS#11 token), with certificates whose key can't be downloaded.
- [Timestamp authority](timestamping.md): RFC 3161 timestamps at `/tsa` for code signing and
  `openssl ts`, setting it up and rotating it.
- [Revocation](revocation.md): the CRL and the OCSP responder at `/ocsp`, which clients check
  which, and OCSP stapling.

## Running it

- [Getting started](getting-started.md): the offline root, the server, trusting the root, the
  first certificates.
- [Deployment](deployment.md): Docker, systemd, and keys on a hardware token (PKCS#11).
- [Configuration](configuration.md): every `config.toml` setting, and the certificate profiles.
- [Users and teams](users-and-teams.md): roles, team names and limits, team tokens and EAB keys.
- [Single sign-on (OIDC)](sso.md) and [two-factor login (TOTP)](two-factor.md).
- [Expiry notifications](notifications.md): email and webhook digests per team.
- [Monitoring](monitoring.md): Prometheus metrics, alerts, and forwarding the audit log to a
  SIEM.
- [Operations](operations.md): backups, password resets, automation, intermediate rotation and
  logs.
- [Security notes](security.md): how keys, logins, tokens and the other parts are protected,
  and what is not implemented yet.
- [Post-quantum cryptography](post-quantum.md): the hybrid key exchange Notario uses, how to
  find and fix classical-only services, and why certificates stay ECDSA for now.
- [Development](development.md): tests, the end-to-end script, fuzzing and the screenshots.
