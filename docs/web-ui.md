# The web UI

The web UI runs at `https://<hostname>/` on the server. Everyone logs in. Administrators see
every page; other users see the certificates, endpoints and audit events of their teams (see
[Users and teams](users-and-teams.md)). The pages follow the browser's light or dark theme.

The screenshots come from a demo server with made-up data; `scripts/screenshots.sh` makes them
again.

## Logging in

A user name and password, followed by a code if [two-factor login](two-factor.md) is on, or a
**Sign in with SSO** button when [single sign-on](sso.md) is set up. Failed logins are rate
limited per address and per user name.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/login-dark.png">
  <img alt="The login page with user name and password fields" src="images/login-light.png">
</picture>

## Dashboard

Counts of active, expiring, expired and revoked certificates, the root and intermediate CAs
with their fingerprints and the CRL, endpoints that need attention, certificates expiring soon
and the latest ones issued.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/dashboard-dark.png">
  <img alt="The dashboard: certificate counts, the root and intermediate CA, endpoints needing attention and certificates expiring soon" src="images/dashboard-light.png">
</picture>

## Certificates

Search by name, SAN or serial, and filter by status, profile, team or ACME account. **No team** lists the certificates no team
owns (administrators only).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/certs-dark.png">
  <img alt="The certificate list with names, profiles, expiry dates, status and who issued each one" src="images/certs-light.png">
</picture>

### Issuing

**Issue** makes a TLS server, TLS client or code-signing certificate. Either the server
generates the key (shown or downloadable once, and stored encrypted if `store_private_keys` is
on), or you paste a CSR and the key never leaves your machine. The names must fit one of your
teams.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/cert-new-dark.png">
  <img alt="The issue form: profile, names, validity, and generating a key or pasting a CSR" src="images/cert-new-light.png">
</picture>

### One certificate

Details and fingerprints, downloads (PEM files, a ZIP, or a PFX with a password for Windows,
IIS, signtool and Java), renew and revoke, the endpoints where the scanner saw it, and its audit
history.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/cert-dark.png">
  <img alt="A certificate page: details, downloads, PFX export, renew and revoke, where it was seen, and its history" src="images/cert-light.png">
</picture>

## SSH

Sign a user certificate for a pasted public key (or use `notario ssh login`), sign a host
certificate, and list, filter and revoke SSH certificates. The **Setup** part shows the CA
keys, the `known_hosts` line and the sshd snippet. See [SSH certificate authority](ssh.md).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/ssh-dark.png">
  <img alt="The SSH page: user and host certificate forms and the list of SSH certificates" src="images/ssh-light.png">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/ssh-cert-dark.png">
  <img alt="One SSH certificate: principals, validity, key and CA fingerprints, download and revoke" src="images/ssh-cert-light.png">
</picture>

## Signing

Managed code-signing keys: generated on the server (or its PKCS#11 token) and never
downloadable. Administrators create keys, switch the approval requirement and retire keys;
team admins and members see their teams' keys. The link shows for administrators and team
admins. See [Managed signing keys](code-signing.md).

## ACME

External Account Binding keys for ACME clients (global or limited to a team), and the
accounts registered with them, which can be deactivated here. Client recipes are on the
server's `/docs/acme` page.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/acme-dark.png">
  <img alt="The ACME page: the directory URL, EAB keys and accounts" src="images/acme-light.png">
</picture>

## API tokens

Tokens for scripts and CI. Each can be limited to scopes (`read`, `issue`, `revoke`, `keys`,
`audit`, `ssh-host`, `sign`), names, profiles, a maximum validity and an expiry date, and bound
to a team. A token with `sign` lists the signing keys it may use (a team token may leave the
list empty for all of its team's keys). The token is shown once.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/tokens-dark.png">
  <img alt="The API tokens page: the create form and the list of tokens with their limits" src="images/tokens-light.png">
</picture>

## Endpoints

What each TLS endpoint really serves: `ok`, `outdated` (a renewed certificate was never
deployed), `foreign` (another CA's certificate), expiring, revoked, a name mismatch, a missing
intermediate or `unreachable`. Names come from the active TLS server certificates; add other
`host:port` entries by hand and mute the ones you don't care about. Under **Serving**, each endpoint
shows whether the last handshake was [post-quantum](post-quantum.md) (a hybrid ML-KEM group such
as X25519MLKEM768) or classical, and whether the server staples an OCSP response.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/endpoints-dark.png">
  <img alt="The endpoints page: one ok endpoint that staples OCSP, one outdated, one foreign and one unreachable" src="images/endpoints-light.png">
</picture>

**Certificates from other CAs** (linked from the top of the page, at `/external`) lists every
certificate Notario didn't issue: what the scanner found as `foreign`, and certificates you paste
in (an appliance, a VPN, a public CA's). Their expiry goes into the daily notifications, like
Notario's own. A team sees the ones whose names fall within its names, and its operators may
import, mute and remove them; the rest are for administrators. Each has a detail page with its
PEM and the endpoints that served it.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/external-dark.png">
  <img alt="Certificates from other CAs: the import form and three certificates, one expiring in 11 days, one muted and one found by the scanner" src="images/external-light.png">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/external-cert-dark.png">
  <img alt="A certificate from another CA: its names, issuer, validity and fingerprint, the endpoint that served it, its PEM, and the mute and remove buttons" src="images/external-cert-light.png">
</picture>

## Audit

Every issuance, renewal, revocation, download, login and change, with the actor and client
address, filtered by action, actor, target, outcome and time. Team operators and admins see their team's
events. It can also be [forwarded to a SIEM](monitoring.md#forwarding-the-audit-log-to-a-siem). Administrators
see the result of the last check of its [hash chain](monitoring.md#a-tamper-evident-audit-log).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/audit-dark.png">
  <img alt="The audit log: the hash chain badge, then time, action, actor, client address, target and details" src="images/audit-light.png">
</picture>

## Teams and users

Teams own the certificates for their names. A team page has the members and their roles, the
notification settings, and (for administrators) the names, limits and SSH principals. See
[Users and teams](users-and-teams.md) and [Notifications](notifications.md).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/teams-dark.png">
  <img alt="The teams list with each team's names and limits" src="images/teams-light.png">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/team-dark.png">
  <img alt="A team page: members and roles, notification settings, and names and limits" src="images/team-light.png">
</picture>

**Users** (administrators only) creates users, resets passwords, makes administrators, disables
accounts and resets two-factor login.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/users-dark.png">
  <img alt="The users page: each user's teams, the administrator badge, and disable, make admin and reset password buttons" src="images/users-light.png">
</picture>

## Settings

Your password, [two-factor login](two-factor.md), command-line sessions, your teams, and the
server's main settings.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/settings-dark.png">
  <img alt="The settings page: password, two-factor login, command-line sessions, teams and server settings" src="images/settings-light.png">
</picture>

Turning on two-factor login shows a QR code for the authenticator app:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/settings-2fa-dark.png">
  <img alt="Two-factor setup: a QR code, the key to type by hand, and the field for the first code" src="images/settings-2fa-light.png">
</picture>

## Install and docs

**Install** has the one-line trust installers for Linux and Windows, with the root
fingerprint, manual downloads, the CLI and the SSH setup commands. It also works without
logging in, so new machines can use it. **Docs** has guides filled in with this server's URLs
and fingerprints, and the Claude Code skill.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/install-dark.png">
  <img alt="The install page: installer commands, the root fingerprint and downloads" src="images/install-light.png">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/docs-dark.png">
  <img alt="The docs index served by the server" src="images/docs-light.png">
</picture>

The **command-line login** page (`/device`) is in [The notario CLI](cli.md#logging-in-from-the-command-line).
