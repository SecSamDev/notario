# Post-quantum cryptography

Many systems record encrypted traffic today. A future quantum computer could decrypt it later
("harvest now, decrypt later"). The fix is a post-quantum key exchange: **ML-KEM** (FIPS 203),
paired with a classical X25519 exchange in the hybrid group **X25519MLKEM768**. The session stays
safe as long as either half holds.

Signatures are a different problem. A forged signature needs a quantum computer at the moment of
signing, so certificates can move to post-quantum signatures later, once clients support them.

## What Notario does

Every TLS connection Notario makes or accepts uses the aws-lc-rs provider for rustls. It offers
X25519MLKEM768 first and falls back to X25519, P-256 and P-384 for older peers:

- **Server:** the HTTPS listener (web UI, API, ACME, downloads).
- **CLI:** the `notario` CLI's connections to the server.
- **Outgoing connections:** the endpoint scanner, SMTP, webhooks, OIDC and audit forwarding to
  the SIEM.

A client that offers only classical groups still connects. You can check the listener with
OpenSSL 3.5 or later:

```sh
openssl s_client -connect ca.lan:443 -groups X25519MLKEM768 -brief </dev/null 2>&1 | grep -i group
# Negotiated TLS1.3 group: X25519MLKEM768
```

Plain HTTP on port 80 (the root certificate, CRLs and installers) is not encrypted at all. Those
files are public and signed, so this is fine.

## Which of your services are post-quantum

The [endpoint scanner](web-ui.md#endpoints) records the TLS version and key-exchange group it
negotiated with each endpoint:

- **post-quantum:** a hybrid ML-KEM group such as `X25519MLKEM768`.
- **classical:** anything else, for example `X25519` or `secp256r1`.

The Endpoints page shows this in the **Key exchange** column. `GET /api/v1/endpoints` returns
`tls_version`, `kx_group` and `post_quantum` (null until the next successful scan). The scanner
offers the hybrid group first, so `classical` means the server does not support it.

## Turning it on for your services

Certificates from Notario work unchanged with a post-quantum key exchange: the key exchange is
negotiated separately from the certificate.

- **nginx** built against OpenSSL 3.5 or later (Debian 13, Ubuntu 25.04 and newer):

  ```nginx
  ssl_protocols TLSv1.2 TLSv1.3;
  ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;
  ```

  OpenSSL 3.5 already offers X25519MLKEM768 by default. An explicit `ssl_ecdh_curve` without it
  turns it off.
- **Apache httpd** with OpenSSL 3.5 or later:
  `SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1:secp384r1`.
- **HAProxy** with OpenSSL 3.5 or later: `curves X25519MLKEM768:X25519:P-256:P-384` on the
  `bind` line.
- **Go programs (Caddy, Traefik and others)** built with Go 1.24 or later offer X25519MLKEM768 by
  default, unless the curve preferences are set explicitly. In Traefik, leave `curvePreferences`
  unset or add `X25519MLKEM768` to it.
- **Rust programs using rustls** with its default aws-lc-rs provider prefer it in recent 0.23
  releases. Programs using the `ring` provider can't offer it.
- **OpenSSH 10 and later** use `mlkem768x25519-sha256` by default, also with Notario's SSH
  certificates. Older versions (9.0 to 9.9) offer `sntrup761x25519-sha512`, which is also
  post-quantum.

After a change, run **Scan** on the endpoint to see the new key exchange.

## What stays classical for now

- **Certificates:**
  - The root and the intermediate use ECDSA P-384 with SHA-384.
  - TLS leaf certificates use P-256 (or RSA when asked), code-signing certificates RSA-3072.
  - ML-DSA certificates (FIPS 204) would break most clients today: browsers other than Chrome,
    Windows, macOS, Java and most appliances can't verify them yet. Notario may add an opt-in
    ML-DSA hierarchy next to the ECDSA one once they can.
- **SSH certificates:** Ed25519 or ECDSA. Post-quantum SSH signatures are still only
  Internet-Drafts.
- **Keys at rest:** sealed with AES-256-GCM. AES-256 is already considered safe against quantum
  attacks.
