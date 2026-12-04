---
name: notario
description: Issue, renew, revoke and install certificates from the homelab CA at {{ v.https_base }}. Use when a homelab service (web app, API, firewall, NAS, game server, Docker container, Rust/axum app) needs a TLS certificate; when a Linux or Windows machine must trust the homelab root CA; when an EXE, MSI or PowerShell script needs code signing; or when Caddy, Traefik, certbot, acme.sh or OPNsense should get certificates automatically over ACME from the homelab CA.
---

# Notario (homelab CA)

The homelab runs its own two-tier PKI:

- **Root CA** "{{ v.root_name }}": kept offline, trusted by every laptop/PC.
  SHA-256 fingerprint: `{{ v.root_sha256 }}`
- **Intermediate CA** on `{{ v.https_base }}`: signs every certificate (TLS server, TLS client,
  code signing) through its web UI, REST API and ACME endpoint.

| What | Where |
|---|---|
| Web UI | {{ v.https_base }}/ |
| REST API | {{ v.https_base }}/api/v1 (bearer token) |
| ACME directory | {{ v.acme_directory }} |
| Root certificate | {{ v.http_base }}/ca/root.crt (PEM), /ca/root.der |
| Chain (intermediate + root) | {{ v.http_base }}/ca/chain.pem |
| CRL | {{ v.http_base }}/crl/intermediate.crl |
| Trust installers | {{ v.http_base }}/install/linux.sh, {{ v.http_base }}/install/windows.ps1 |

## Authentication

API calls need a token created in the web UI (**API tokens** page). Read it from the
environment; never write it into files, commits or chat output:

```sh
export NOTARIO_URL="{{ v.https_base }}"
export NOTARIO_TOKEN="notario_..."   # ask the user to set this if it is missing
```

If `NOTARIO_TOKEN` is not set, ask the user to create a token in the web UI and export it. Do not
try to work around missing auth.

Tokens can be scoped: limited to some actions (`read`, `issue`, `revoke`, `keys`, `audit`),
profiles, names (e.g. `*.k8s.lan`) and a maximum validity. `GET /api/v1/token` (or
`notario whoami`) shows what the current token may do. A `403` means the token doesn't allow the
request: tell the user which scope or name is missing instead of retrying. A certificate
outside the token's names answers `404`, as if it didn't exist. A token may belong to a team
(`whoami` shows `team`): the team's names and limits apply on top of the token's, so ask a team
admin or an administrator when a name is outside the team.

## Decide what the user needs

1. **A machine should trust the CA** → `references/trust.md` (one-line installers).
2. **A one-off certificate for a service** → issue it via the API (below), then configure the
   service with `references/services.md`.
3. **A service that should renew by itself** → ACME, see `references/acme.md`. Prefer this for
   anything that supports ACME (Caddy, Traefik, certbot, acme.sh, OPNsense, cert-manager).
4. **Sign an EXE/MSI/script** → `references/code-signing.md`.
5. **SSH logins or host keys** (certificates instead of `authorized_keys`, `known_hosts` without
   first-use prompts, revoking access, `linux.sh --ssh-server/--ssh-host-token/--ssh-client`)
   → `references/ssh.md`.
6. **Anything about the API** → `references/api.md`.
7. **Is the new certificate actually deployed?** → `GET /api/v1/endpoints` (or
   `notario endpoints --problems`): the server scans every name of its TLS certificates and reports
   `outdated` when a host still serves an older certificate, `foreign` for certificates from
   another CA, and incomplete chains (serve `fullchain.pem`, not `cert.pem`).

## Issue a TLS certificate (most common)

Use `scripts/issue-cert.sh` (Linux/macOS) or `scripts/issue-cert.ps1` (Windows):

```sh
scripts/issue-cert.sh wiki.lan 10.0.0.5 --out ./certs
# → ./certs/wiki.lan.{crt,key,fullchain.crt,chain.crt}
```

Or directly with curl (requires `jq`):

```sh
curl -fsS -H "Authorization: Bearer $NOTARIO_TOKEN" -H 'Content-Type: application/json' \
  -d '{"profile":"tls-server","common_name":"wiki.lan","sans":["wiki.lan","10.0.0.5"],"days":365}' \
  "$NOTARIO_URL/api/v1/certificates" > resp.json
jq -r .certificate_pem resp.json > server.crt
jq -r .fullchain_pem   resp.json > fullchain.crt
jq -r .private_key     resp.json > server.key && chmod 600 server.key
```

Rules of thumb:

- Put **every** name and IP clients use into `sans`. Browsers ignore the common name.
- Services should serve the **full chain** (leaf + intermediate), `fullchain_pem`.
- Private keys are secrets: `chmod 600`, never commit them, never print them in chat.
- To keep a private key off the server, generate a CSR locally and send it as `csr`
  (see `references/api.md`).
- Default validity is 365 days (max 825). Note the expiry date for the user, or use ACME.

## Verify

```sh
openssl verify -CAfile <(curl -fsS {{ v.http_base }}/ca/root.crt) -untrusted <(curl -fsS {{ v.http_base }}/ca/intermediate.crt) server.crt
openssl s_client -connect host:443 -servername host </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -dates -ext subjectAltName
curl -v https://host/   # after the root is installed on this machine
```

## Renew or revoke

```sh
curl -fsS -X POST -H "Authorization: Bearer $NOTARIO_TOKEN" -H 'Content-Type: application/json' -d '{}' "$NOTARIO_URL/api/v1/certificates/<serial>/renew"
curl -fsS -X POST -H "Authorization: Bearer $NOTARIO_TOKEN" -H 'Content-Type: application/json' -d '{"reason":"key-compromise"}' "$NOTARIO_URL/api/v1/certificates/<serial>/revoke"
```

Revoke when a key leaked or a service is gone. Revocation updates the CRL immediately.
