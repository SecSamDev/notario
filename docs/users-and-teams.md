# Users and teams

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
| `admin` (team admin) | + download stored keys and PFX files; sign with the team's [managed signing keys](code-signing.md) and approve their signing requests | manage members, team API tokens, team EAB keys, team notifications |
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

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/team-dark.png">
  <img alt="A team page: members and roles, notification settings, and the names, limits and SSH principals" src="images/team-light.png">
</picture>
