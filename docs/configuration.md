# Configuration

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
| `keys.intermediate.backend` | `file` | `file` (`intermediate.key`) or `pkcs11`, with `module`, `token_label`, `key_label`, `pin_file`. See [Keys on a hardware token](deployment.md#keys-on-a-hardware-token-pkcs11) |
| `keys.ssh_user.backend`, `keys.ssh_host.backend` | `file` | `file` (sealed `ssh_user_ca.key` / `ssh_host_ca.key`) or `pkcs11`, same fields. Written by `init` and `ssh init`. See [SSH certificate authority](ssh.md) |
| `keys.tsa.backend` | `file` | `file` (sealed `tsa.key`) or `pkcs11`, same fields. Written by `tsa init`. See [Timestamp authority](timestamping.md) |
| `tsa.policy_oid` | `1.3.6.1.4.1.32473.1` | Policy OID in every timestamp (the default is an example OID: set your own). Requests naming another policy are refused |
| `tsa.max_concurrent` | 8 | Timestamp requests signed at the same time (1 to 256); more wait |
| `keys.ocsp.backend` | `file` | `file` (sealed `ocsp.key`) or `pkcs11`, same fields. Written by `ocsp init`. See [Revocation](revocation.md) |
| `ocsp.validity_hours` | 4 | How long an OCSP answer is valid (1 to 168): the longest a revocation goes unseen by clients that cached one |
| `ocsp.max_concurrent` | 8 | OCSP answers signed at the same time (1 to 256); more wait |
| `ocsp.aia` | `true` | Name the responder in the AIA of new certificates once `ocsp init` has run |
| `metrics.enabled` / `listen` / `bearer_token_file` | `false` / `127.0.0.1:9469` / none | Prometheus metrics on a separate listener. See [Monitoring](monitoring.md) |
| `proxy.https_proxy_protocol` | `false` | Require a PROXY protocol v1 header on HTTPS (TLS-passthrough proxy such as nginx `stream` with `proxy_protocol on`), so logs show the real client IP |
| `proxy.trusted` | `127.0.0.0/8, ::1` | Proxies allowed to send PROXY headers and whose `X-Real-IP`/`X-Forwarded-For` are used. Behind Docker port publishing add the bridge range, e.g. `172.16.0.0/12` |
| `auth.require_mfa_for_admins` | `false` | Administrator rights need a second factor on password logins. See [Two-factor login](two-factor.md) |
| `ssh.user_hours`, `ssh.user_max_hours` | `16`, `24` | Lifetime of SSH user certificates (default, maximum a request may ask for) |
| `ssh.host_days`, `ssh.host_max_days` | `30`, `90` | Lifetime of SSH host certificates |
| `ssh.user_extensions` | all five | Extensions in user certificates: `permit-pty`, `permit-agent-forwarding`, `permit-port-forwarding`, `permit-X11-forwarding`, `permit-user-rc` |
| `ssh.host_patterns` | from `acme.allowed_suffixes` | Host patterns of the `/ssh/known_hosts` line, e.g. `["*.lan", "10.0.*"]` |
| `auth.cli_session_hours` | `12` | Longest command-line session (`notario login --web`), 1 to 720. See [Logging in from the command line](cli.md#logging-in-from-the-command-line) |
| `audit.retention_days` | 365 | Audit events older than this are deleted (checked daily) |
| `audit.forward.*` | off | Send audit events to a SIEM as syslog over TLS. See [Forwarding the audit log to a SIEM](monitoring.md#forwarding-the-audit-log-to-a-siem) |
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
| `timestamping` | RSA-3072 | 1825 / 1825 | timeStamping only, critical. Only `notario-server tsa init` issues it (see [Timestamp authority](timestamping.md)) |
| `ocsp-signing` | P-256 | 365 / 730 | OCSPSigning, ocsp-nocheck, no OCSP URL. Only `notario-server ocsp init` issues it (see [Revocation](revocation.md)) |

825 days is Apple's limit for TLS certificates that chain to a user-installed root.
