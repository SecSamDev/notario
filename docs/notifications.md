# Expiry notifications

Once a day, after `notify.hour_utc`, every active certificate that crosses one of
`notify.expiry_days` (30, 14, 7 and 1 by default) is announced to the team that owns it. So is
every endpoint that needs attention, and every certificate from another CA (the scanner's
`foreign` finds and imported ones, see [the web UI](web-ui.md#endpoints)), unless muted. Each team
gets one digest per channel:

- **Email** to the team's addresses, through `[notify.smtp]`.
- **A webhook:** `json` (`{event, team, certificates[], endpoints[], external[]}`), `slack` (incoming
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
