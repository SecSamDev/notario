# Operations

- **Backup:** `notario-server backup --out ca-backup.tar.gz` writes the config, the
  intermediate key, `master.key`, the sealed SSH CA, TSA and OCSP keys, `tsa.crt`, `ocsp.crt` and a consistent
  database snapshot (which includes the sealed managed signing keys).
  Treat the file like the key. Keep the offline `root/` directory backed up separately. Keys
  on a PKCS#11 token are not in the backup, and `backup` lists them.
- **Check the audit log:** `notario-server audit verify` checks the hash chain and the hourly
  checkpoints (the server also does it daily). See
  [Monitoring](monitoring.md#a-tamper-evident-audit-log).
- **Reset the admin password:** `notario-server user set-password admin` (it ends that user's
  sessions). If the admin also lost their second factor: `notario-server user reset-mfa admin`.
  Users and teams: see [Users and teams](users-and-teams.md).
- **Automation:** `notario-server token NAME` and `notario-server eab LABEL` print a new API token or
  EAB key. Restrict tokens with `--scope read,issue --names '*.k8s.lan' --profile tls-server
  --max-days 90 --expires 90d`, and bind them to a team with `--team payments`; `notario whoami`
  shows what a token may do.
- **Is everything deployed?** The **Endpoints** page (and `notario endpoints --problems`) lists hosts
  that serve an outdated, foreign, expiring or revoked certificate, or no intermediate. Add
  appliances on other ports (`proxmox.lan:8006`) by hand; mute entries you don't care about.

  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="images/endpoints-dark.png">
    <img alt="The endpoints page: one ok, one outdated, one foreign and one unreachable endpoint" src="images/endpoints-light.png">
  </picture>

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
  and can be [forwarded to a SIEM](monitoring.md#forwarding-the-audit-log-to-a-siem).
