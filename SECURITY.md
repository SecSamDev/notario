# Security policy

Notario is a certificate authority: a bug in it can let someone obtain certificates that your
machines trust. It is a homelab project and has not been independently audited. Read
[Security notes](README.md#security-notes) for what it protects, what it doesn't, and what is not
implemented yet.

## Reporting a vulnerability

Please **don't open a public issue** for security problems. Report them privately through GitHub:
**Security → Report a vulnerability** on this repository.

Include what you found, how to reproduce it, and the version or commit you tested. You should
get an answer within a week. Once a fix is released, the advisory is published with credit,
unless you'd rather stay anonymous.

Examples of what is in scope:

- Issuing, renewing, revoking or downloading certificates or keys beyond what a user, team,
  API token or ACME account is allowed to.
- Bypassing ACME validation, External Account Binding or `allowed_suffixes`.
- Authentication, session or CSRF flaws in the web UI, and ways around the login rate limits.
- Reading the intermediate key, `master.key` or stored secrets through the server.
- SSRF through the endpoint scanner or notification webhooks beyond what's documented.

## Supported versions

Only the latest release gets security fixes.
