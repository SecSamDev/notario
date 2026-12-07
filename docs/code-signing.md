# Managed signing keys

Notario 0.7 can keep code-signing keys itself. A managed signing key is generated on the server
and never leaves it. It is sealed with `master.key` in the database, or generated on the
intermediate's PKCS#11 token. Its code-signing certificate is an ordinary certificate in the
inventory, except that its key can't be downloaded: `key.pem`, the PFX and the key inside the
ZIP bundle are refused (HTTP 403), in the web UI and the API alike.

This is the alternative to a code-signing PFX in a CI secret store. A leaked PFX signs anything
until someone notices. A managed key can only be used through Notario's signing API: the client hashes the file,
Notario signs the digest, and every signature is audited. A key can require a second person's
approval for each signature.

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
- **Team (`--team`):** the team whose admins (and team tokens with the `sign` scope) may sign
  with the key.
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

## Signing with a key

The file never goes to Notario. signtool computes the digest of what it is about to sign
(`/dg`), Notario signs that digest, and signtool embeds the signature (`/di`). `notario sign`
does all of it:

```powershell
$env:NOTARIO_TOKEN = "notario_…"          # or `notario login --web` as a team admin
notario sign file --key release --reason "release 1.2" setup.exe app.msi script.ps1
```

- **What it runs:** it fetches the key's certificate (DER), then runs
  `signtool sign /fd <alg> /f <cert> /dg <tmp> files…`. It sends each `<file>.dig` to
  `POST /api/v1/sign` and writes `<file>.dig.signed`. Then it runs `signtool sign /di <tmp>
  files…` and `signtool timestamp /tr <tsa> /td <alg> files…`, and deletes the temporary
  directory.
- **Options:**
  - `--digest-alg`: by default the key's own (SHA-384 for a P-384 key);
  - `--signtool PATH` (or `NOTARIO_SIGNTOOL`; default `signtool` on `PATH`);
  - `--tsa URL`: by default the server's own TSA, over plain HTTP, because signtool refuses
    `https://` timestamp URLs;
  - `--no-timestamp`;
  - `--token-file`;
  - `--wait SECONDS`: how long it waits for an approval (default an hour).
- **Files** in one run must have different names; signtool names the digests after them.
- **Approval:** when the key requires it, the command prints the request id and the key's page,
  waits, and continues once someone approves. A denial stops it with the approver's note.
- **`notario sign digest --key K FILE.dig…`** does only the middle step, for `.dig` files made
  elsewhere (another machine, or a build that runs signtool itself). It works on any OS.

**Checked on Windows 11** (signtool 10.0.28000) on 2026-12-07:
- what was signed: EXEs, a PowerShell script and an MSI, with RSA-3072, ECDSA P-256 and ECDSA
  P-384 keys;
- `signtool verify /pa /tw` reports success with 0 warnings and a timestamp;
- `Get-AuthenticodeSignature` says `Valid` for the script.

The same steps without `notario`, in PowerShell:

```powershell
$ca = "https://ca.lan"
$h  = @{ Authorization = "Bearer $env:NOTARIO_TOKEN" }
Invoke-WebRequest "$ca/api/v1/sign/keys/release/cert?format=der" -Headers $h -OutFile release.cer
signtool sign /fd sha256 /f release.cer /dg . setup.exe          # writes setup.exe.dig
$body = @{ key = "release"; digest_alg = "sha256"; file_name = "setup.exe"; reason = "release 1.2"
           digest = (Get-Content -Raw setup.exe.dig).Trim() } | ConvertTo-Json
$r = Invoke-RestMethod "$ca/api/v1/sign" -Method Post -Headers $h -ContentType application/json -Body $body
Set-Content -NoNewline -Encoding ascii setup.exe.dig.signed $r.signature
signtool sign /di . setup.exe                                     # embeds the signature
signtool timestamp /tr "http://ca.lan/tsa" /td sha256 setup.exe   # http: signtool refuses https
```

### The API

| Call | What it does |
|---|---|
| `GET /api/v1/sign/keys` | The keys the caller may sign with: name, team, key type, `digest_algs`, `require_approval`, certificate. |
| `GET /api/v1/sign/keys/{name}/cert` | The key's current certificate: PEM, `?format=der`, or `?chain=true` for PEM with the intermediate. |
| `POST /api/v1/sign` | `{"key", "digest_alg": "sha256" \| "sha384", "digest": "<base64>", "file_name", "reason"}`. Returns `{"status": "signed", "signature": "<base64>"}`, or 202 with a `request_id` when the key needs approval. |
| `GET /api/v1/sign/{id}` | A request's status: `pending`, `signed` (with `signature`), `denied`, `expired` or `failed`. |
| `GET /api/v1/sign/requests` | Requests the caller may decide (`?all=true` for every status, `?key=`). |
| `POST /api/v1/sign/{id}/approve`, `/deny` | Decide a request, with an optional `{"note"}`. |

- **The signature** is what signtool expects in `.dig.signed`: RSA PKCS#1 v1.5 over the digest
  (a DigestInfo), or a DER `ECDSA-Sig-Value`.
- **Digest algorithms:** an RSA key signs SHA-256 and SHA-384 digests. An ECDSA key signs the
  hash that matches its curve: P-256 with SHA-256, P-384 with SHA-384 (`signtool /fd sha384`).
- **Limits:** the digest must have the algorithm's exact length. `file_name` (required, up to 260
  characters) and `reason` (optional, up to 500) are for the audit log and the approver; control
  characters are refused. A request body is at most 8 KiB.
- **A retired key, or one whose certificate is revoked or expired, signs nothing.** Renew the
  certificate first.

### Who may sign

Signing needs the `sign` scope. Like `ssh-host`, it is not part of `*`, so no existing token
gains it.

- **Administrators** may sign with every key.
- **Team admins** may sign with their team's keys, from a command-line session
  (`notario login --web`). Operators and viewers can't.
- **API tokens** get `sign` only when it is named, with the keys they may use:
  - a team token signs with its team's keys, or only with those listed in `--signing-key`;
  - a global token must list its keys.

  ```sh
  notario-server token ci-release --team builds --scope sign --signing-key release
  notario-server token nightly --scope sign --signing-key nightly
  ```

  The **API tokens** page has a **Signing keys** field for the same.
- Keys of other teams look like they don't exist (404).

### Approval (four-eyes)

When a key requires approval, `POST /api/v1/sign` answers 202 with a `request_id`. The request
waits an hour for a decision. The client polls `GET /api/v1/sign/{id}` until it is `signed` and
takes the signature from there.

- **Who decides:** an administrator, or an admin of the key's team, on the key's page under
  **Signing** (Approve, with an optional note, or Deny), or through the API from a command-line
  session. Tokens never decide.
- **Not the requester:** nobody can decide their own request, and the user who made a token
  can't decide that token's requests.
- **Expiry and housekeeping:** an undecided request expires after an hour. Retiring a key denies
  its pending requests. A key holds at most 50 pending requests. Finished requests are deleted
  after 90 days; the audit log keeps them.
- The approver signs: the signature is made when the request is approved.

### Audit and metrics

- **`sign.request`:** a request waiting for approval, or a refused request (outcome `denied`,
  with the reason).
- **`sign.approve`** and **`sign.deny`:** decisions, including refused ones (four-eyes).
- **`sign.issue`:** a signature, recorded under the requester's name, with the key, digest,
  file name, reason and certificate (and `approved_by` after an approval).
- Every event has target `signing-key:<name>`, so team audit views include them.
- The metric `notario_signatures_total{outcome}` counts `signed`, `pending`, `denied`, `refused`,
  `expired` and `failed`.

Timestamp the signed files with Notario's [timestamp authority](timestamping.md), so they keep
validating after the certificate expires or the key is retired.
