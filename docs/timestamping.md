# Timestamp authority (RFC 3161)

Notario 0.7 can act as an RFC 3161 timestamp authority (TSA). A timestamp proves that a hash
existed at a given time. Code signing uses it so a signature stays valid after the signing
certificate expires. `signtool /tr`, `osslsigncode -ts`, `jarsigner -tsa` and `openssl ts`
all speak it. Windows PowerShell 5.1's `Set-AuthenticodeSignature -TimestampServer` does
**not**: it sends the older Authenticode timestamp request (`signtool /t`), which Notario
refuses with HTTP 415. Sign scripts with PowerShell, then timestamp them with `signtool
timestamp /tr`.

- **Endpoint:** `POST http://<ca>/tsa`, also over HTTPS (but signtool refuses `https://`
  timestamp URLs with "Invalid Timestamp URL", so give it the `http://` one; the token is
  signed, so TLS adds nothing). It takes a DER `TimeStampReq` with
  `Content-Type: application/timestamp-query` and answers with `application/timestamp-reply`.
  There is no login: like the CRL, it is public, and it only signs hashes.
- **Who trusts the timestamps:** only machines that trust the Notario root. Those are the same
  machines that trust the code-signing certificates Notario issues, so using a private TSA for
  private code signing loses nothing. For code shipped outside the homelab, use a public TSA.

## Setting it up

```sh
notario-server tsa init                        # RSA-3072 key, sealed in tsa.key (or on the intermediate's token)
notario-server tsa init --key-type ecdsa-p256  # or ecdsa-p384, rsa4096
notario-server tsa init --file                 # a sealed file even if the intermediate is on a token
notario-server tsa init --pkcs11-module … --pkcs11-token … --pkcs11-pin-file …   # another token
notario-server tsa init --name "Homelab Timestamp Authority" --days 1825
```

Then restart the server. `tsa init` does the following:

- **The key follows the intermediate.**
  - With a file intermediate, the key is sealed with `master.key` in `tsa.key`, and that file
    opens only as the TSA key.
  - With an intermediate on a PKCS#11 token, the key is generated on the same token, labelled
    `notario-tsa-<date>` (or `--key-label`), and recorded as `[keys.tsa]` in `config.toml`.
- **The certificate** is issued by the intermediate with the `timestamping` profile: the
  `timeStamping` extended key usage, alone and marked critical, as RFC 3161 requires. It is
  written to `tsa.crt` and served at `http://<ca>/ca/tsa.crt`. It also appears on the
  **Certificates** page, so it gets expiry notifications and can be revoked like any other.
- **Nobody can request a `timestamping` certificate** through the web UI, the API or ACME. Only
  `tsa init` makes one.
- **The default key is RSA-3072**, the same as code-signing certificates, because every
  Authenticode verifier accepts it. ECDSA keys (`--key-type ecdsa-p256`) give smaller tokens.
  They verify with OpenSSL and with signtool on Windows 11. Check older Windows versions before
  relying on them.
- `notario-server status` shows the TSA, and `backup` includes `tsa.key` and `tsa.crt`. A key on
  a token is not in the backup, and `backup` says so.

## Settings

```toml
[tsa]
policy_oid = "1.3.6.1.4.1.32473.1"   # the policy written into every timestamp
max_concurrent = 8                   # requests signed at the same time; more wait
```

- **`policy_oid`:** the default is under the IANA enterprise number reserved for
  documentation (32473, RFC 5612). Set an OID under your own enterprise number if you have one.
  A request that names another policy is refused. A request that names none gets this one.
- **`max_concurrent`:** a slow token can't be flooded, because requests over the limit wait.

## What the timestamps contain

- **Hash algorithms:** SHA-256, SHA-384 and SHA-512 imprints. Anything else is refused with
  `badAlg`.
- **Accuracy:** 1 second. `genTime` comes from the server clock, so keep it synchronised
  (NTP or chrony).
- **Nonce:** echoed when present.
- **Serial number:** a random 128-bit number per token.
- **Certificates:** with `certReq`, the token carries the TSA certificate and the intermediate.
  Without it, verifiers need them separately: `/ca/tsa.crt` and `/ca/intermediate.crt`.
- **Signature:** CMS `SignedData` with the signed attributes contentType, messageDigest and
  signingCertificateV2 (RFC 5816). It is signed with SHA-256 by RSA and P-256 keys, and with
  SHA-384 by P-384 keys.
- **Refused requests** get HTTP 200 with a rejection inside, as RFC 3161 asks: `badAlg`,
  `badRequest`, `badDataFormat` (not DER, or over 4 KiB), `unacceptedPolicy`,
  `unacceptedExtension`, or `systemFailure` when signing fails. A wrong content type gets HTTP
  415, a body over 4 KiB gets 413, and a server without a TSA answers 503.
- **Metrics:** `notario_timestamps_total{outcome}` counts tokens granted and requests refused
  by reason. Nothing about single timestamps goes to the audit log; `tsa.create` is logged.

## Using it

```sh
# OpenSSL: request, timestamp, verify
openssl ts -query -data build.tar.gz -sha256 -cert -out build.tsq
curl -fsS -H 'Content-Type: application/timestamp-query' --data-binary @build.tsq http://ca.lan/tsa -o build.tsr
curl -fsSLO http://ca.lan/ca/root.crt
openssl ts -verify -data build.tar.gz -in build.tsr -CAfile root.crt
```

```powershell
# Windows: Authenticode with signtool
signtool sign /fd SHA256 /f codesign.pfx /p <password> /tr http://ca.lan/tsa /td SHA256 app.exe
signtool timestamp /tr http://ca.lan/tsa /td SHA256 app.exe      # an already signed file
signtool verify /pa /tw app.exe                                    # /tw warns when there is no timestamp

# PowerShell scripts: sign without -TimestampServer, then add the RFC 3161 timestamp with signtool
Set-AuthenticodeSignature -FilePath script.ps1 -Certificate $pfx -HashAlgorithm SHA256
signtool timestamp /tr http://ca.lan/tsa /td SHA256 script.ps1
```

Checked on Windows 11 (build 26200) with signtool 10.0.28000: `sign /tr` and `timestamp /tr` on
EXEs and a `.ps1`, with RSA-3072 and ECDSA P-256 TSA keys. `signtool verify /pa /tw` reports
the timestamp chain Root → Intermediate → TSA with no warnings, and timestamps made before a
`--replace` still verify afterwards. As with code signing itself, the machine must trust the
root (installers put it in `LocalMachine\Root`) and find the intermediate, which tokens carry
when the client asks for certificates, as signtool does.

```sh
# osslsigncode (cross-compiled Windows binaries): -ts is RFC 3161, -t is the older Authenticode protocol
osslsigncode sign -pkcs12 codesign.pfx -pass '<password>' -ts http://ca.lan/tsa -h sha256 -in app.exe -out app-signed.exe
```

Plain HTTP is fine for timestamps: the token is signed, and the client checks it.

## Rotating the TSA

The TSA certificate lasts at most five years, and never longer than the intermediate. When it
has less than 180 days left, the server logs a warning every day.

```sh
notario-server tsa init --replace        # same options as above
# restart the server
```

`--replace` creates a new key and certificate. The old files are kept as
`tsa.key.old-<serial>` and `tsa.crt.old-<serial>`, and a token key stays on the token. The old
certificate is **not** revoked, because timestamps it signed must keep verifying. Verifiers
check that the TSA certificate was valid at the time of the timestamp, not today. Revoke it
from the certificate page only if the old key was compromised. That invalidates every
timestamp it made.

After an intermediate rotation (a new data directory), run `tsa init` there too. The server
refuses to start with a `tsa.crt` from another intermediate.
