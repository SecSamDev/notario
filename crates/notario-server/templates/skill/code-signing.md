# Code signing EXEs, MSIs and scripts

Code-signing certificates come from the `code-signing` profile (RSA-3072 by default, valid up to
3 years). Machines that trust the homelab root then accept the signatures. Windows shows the
publisher name instead of "Unknown publisher", and AppLocker/WDAC rules can allow by publisher.

## Managed signing keys (the key never leaves the server)

If an administrator created a managed signing key, don't download anything: sign with
`notario sign`, which runs signtool's `/dg` → `POST /api/v1/sign` → `/di` → timestamp steps.
It needs a token or `notario login --web` session with the `sign` scope for that key; some
keys wait for a second person's approval.

```powershell
notario sign file --key release --reason "release 1.2" setup.exe app.msi script.ps1
notario sign digest --key release out\setup.exe.dig     # only the signing step, any OS
```

## Get a certificate

Web UI → Issue → profile "Code signing", or:

```sh
notario issue "Homelab Code Signing" --profile code-signing --org Homelab --pfx-password '<password>' --out ./signing
# or with curl:
curl -fsS -H "Authorization: Bearer $NOTARIO_TOKEN" -H 'Content-Type: application/json' \
  -d '{"profile":"code-signing","common_name":"Homelab Code Signing","organization":"Homelab"}' \
  $NOTARIO_URL/api/v1/certificates > cs.json
curl -fsS -H "Authorization: Bearer $NOTARIO_TOKEN" -H 'Content-Type: application/json' \
  -d '{"password":"<password>"}' $NOTARIO_URL/api/v1/certificates/$(jq -r .certificate.serial cs.json)/pfx -o codesign.pfx
```

Keep the PFX and its password secret (CI secret store, not the repo).

## Always timestamp

A timestamp keeps the signature valid after the certificate expires.
{% if v.tsa_local %}
This server is an RFC 3161 timestamp authority: `{{ v.tsa_url }}` (also over HTTPS, but signtool
only accepts `http://` timestamp URLs). Its
timestamps verify on machines that trust the homelab root, which are the machines that trust
these code-signing certificates anyway. For software shipped outside the homelab, use a public
TSA such as `http://timestamp.digicert.com` instead.
{% else %}
Any public RFC 3161 TSA works with a private CA, for example `http://timestamp.digicert.com` or
`http://timestamp.sectigo.com`. (This server can be its own TSA once an administrator runs
`notario-server tsa init`.)
{% endif %}

## Windows: signtool (Windows SDK)

```powershell
signtool sign /fd SHA256 /f codesign.pfx /p <password> /tr {{ v.tsa_url }} /td SHA256 /d "My App" app.exe
signtool verify /pa /v app.exe
```

## Windows: PowerShell scripts

```powershell
$pfx = Get-PfxCertificate -FilePath codesign.pfx
{%- if v.tsa_local %}
# Windows PowerShell's -TimestampServer only speaks the older Authenticode protocol, which this
# server does not; sign first, then add the RFC 3161 timestamp with signtool.
Set-AuthenticodeSignature -FilePath script.ps1 -Certificate $pfx -HashAlgorithm SHA256
signtool timestamp /tr {{ v.tsa_url }} /td SHA256 script.ps1
{%- else %}
Set-AuthenticodeSignature -FilePath script.ps1 -Certificate $pfx -TimestampServer {{ v.tsa_url }} -HashAlgorithm SHA256
{%- endif %}
Get-AuthenticodeSignature script.ps1
```

With the `AllSigned` execution policy, also add the code-signing certificate to
`Cert:\LocalMachine\TrustedPublisher` on the machines that run the scripts.

## Linux: osslsigncode (cross-compiled Windows binaries, CI)

```sh
osslsigncode sign -pkcs12 codesign.pfx -pass '<password>' -n "My App" \
  -ts {{ v.tsa_url }} -h sha256 -in app.exe -out app-signed.exe
curl -fsSLO {{ v.http_base }}/ca/root.crt
osslsigncode verify -CAfile root.crt -in app-signed.exe
```

## Rust projects

Build for Windows (`cargo build --release --target x86_64-pc-windows-gnu`) and sign
`target/x86_64-pc-windows-gnu/release/app.exe` with osslsigncode in CI. Store the PFX
base64-encoded in a CI secret:

```sh
echo "$CODESIGN_PFX_B64" | base64 -d > /tmp/cs.pfx
osslsigncode sign -pkcs12 /tmp/cs.pfx -pass "$CODESIGN_PASS" -ts {{ v.tsa_url }} -h sha256 -in app.exe -out app-signed.exe
rm -f /tmp/cs.pfx
```

{% if v.tsa_local %}
## Timestamp a file without signing it

```sh
curl -fsSLO {{ v.http_base }}/ca/root.crt
openssl ts -query -data build.tar.gz -sha256 -cert -out build.tsq
curl -fsS -H 'Content-Type: application/timestamp-query' --data-binary @build.tsq {{ v.tsa_url }} -o build.tsr
openssl ts -verify -data build.tar.gz -in build.tsr -CAfile root.crt
```
{% endif %}
## Notes

- SmartScreen reputation is a separate system: a private CA does not give SmartScreen
  reputation on machines outside the homelab.
- Revoke the certificate if the PFX leaks, then issue a new one and re-sign what was built
  after the leak.
