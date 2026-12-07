# Managed signing keys

Notario 0.7 can keep code-signing keys itself. A managed signing key is generated on the server
and never leaves it. It is sealed with `master.key` in the database, or generated on the
intermediate's PKCS#11 token. Its code-signing certificate is an ordinary certificate in the
inventory, except that its key can't be downloaded: `key.pem`, the PFX and the key inside the
ZIP bundle are refused (HTTP 403), in the web UI and the API alike.

This is the alternative to a code-signing PFX in a CI secret store. A leaked PFX signs anything
until someone notices. A managed key can only be used through Notario. Once signing is enabled
(below), each signature is audited and can need a second person's approval.

> **Signing with the keys comes in the next part of 0.7:** `POST /api/v1/sign` (a digest in, a
> signature out), the `sign` scope, the approval flow, and `notario sign` for signtool's
> `/dg` and `/di` steps. This part creates and manages the keys and their certificates.

Ordinary code-signing certificates (the `code-signing` profile on the **Issue** page, the API and
`notario issue`) are unchanged: their key is generated or uploaded as before and stays
downloadable.

## Creating a key

Administrators create keys from the command line or on the **Signing** page.

```sh
notario-server signing-key create release --team builds --cn "Homelab Release Signing"
notario-server signing-key create release --key-type ecdsa-p256 --days 365 --approval
notario-server signing-key create hsm-release --pkcs11            # on the intermediate's token
notario-server signing-key create hsm-release --pkcs11-module … --pkcs11-token … --pkcs11-pin-file …
```

- **Name:** 1 to 64 lowercase letters, digits and dashes. It is how the API, the CLI and the
  audit log refer to the key (`signing-key:<name>`).
- **Team (`--team`):** the team whose admins may sign with the key once signing is enabled.
  Without one, the key is for administrators only. If the team is deleted, the key becomes
  administrator-only.
- **Certificate:** the `code-signing` profile.
  - `--cn` is the publisher name Windows shows (default: the key's name).
  - `--org` defaults to the intermediate's organization.
  - `--days` defaults to 730, at most 1095.
- **Key type:** RSA-3072 by default, which every Authenticode verifier accepts. `rsa4096`,
  `ecdsa-p256` and `ecdsa-p384` are also available.
- **Where the key lives:**
  - **By default:** PKCS#8 sealed with `master.key` (AES-256-GCM), stored in the database, and
    bound to the key's name, so one key's blob can't be moved under another name. It is in
    `backup`, like the rest of the database.
  - **`--pkcs11`:** the key is generated on the intermediate's token, non-extractable, with the
    label `notario-sign-<name>` (`--key-label` to choose another). Another token works through
    `--pkcs11-module`, `--pkcs11-token` and `--pkcs11-pin-file`. The token settings are stored with
    the key; the PIN is read like the intermediate's (`NOTARIO_PKCS11_PIN`, its `_FILE`, the
    systemd credential, or the PIN file). A key on a token is not in the backup.
- **`--approval`:** every signature will need a second person's approval (four-eyes). This
  can be changed later.

## Looking after keys

```sh
notario-server signing-key list
notario-server signing-key show release           # also opens the key and checks it against the certificate
notario-server signing-key update release --approval on
notario-server signing-key retire release
```

- **The Signing page** lists the keys you may see: all of them for administrators, and your
  teams' keys for team members. It shows the team, the certificate and its expiry, the key type
  and where the key lives, whether approval is required, and the status. Administrators create
  keys there, switch approval, and retire keys. The link appears in the navigation for
  administrators and team admins.
- **The certificate page** of a managed key says "managed signing key", links to the key, and
  offers no key, PFX or key-in-ZIP download. In the API, the certificate has
  `"exportable": false`.
- **Renewing** the certificate (web, API or CLI) keeps the same key. The new certificate is not
  exportable either, and the key moves on to it.
- **Retiring** a key stops it for good. Its certificate is revoked with reason
  `cessationOfOperation`, so signatures made with it no longer validate, unless they were
  timestamped before the revocation. A key on a token stays there: delete it with the token's
  tools if you no longer need it.
- **Audit:** `signing_key.create`, `signing_key.update` and `signing_key.retire`, with target
  `signing-key:<name>`. Team audit views include their team's keys.

## Signing in the meantime

Until the signing API arrives, sign with an ordinary code-signing certificate and timestamp
with Notario's [timestamp authority](timestamping.md).
