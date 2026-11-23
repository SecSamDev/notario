# Trusting the homelab root CA

Install the root once on every machine; everything the intermediate signs is then trusted.

Root: **{{ v.root_name }}**
SHA-256 `{{ v.root_sha256 }}`
Windows thumbprint (SHA-1) `{{ v.root_sha1 }}`

## Linux (Debian/Ubuntu, Fedora/RHEL, openSUSE, Arch, Alpine)

```sh
curl -fsSL {{ v.http_base }}/install/linux.sh | sudo sh
# remove again:
curl -fsSL {{ v.http_base }}/install/linux.sh | sudo sh -s -- --uninstall
```

The script downloads the root, refuses to install it if the SHA-256 does not match the pinned
fingerprint, adds it to the system store (`update-ca-certificates` / `update-ca-trust`), to
every user's Chrome/Chromium NSS database and Firefox profile when `certutil` is installed
(`libnss3-tools` / `nss-tools`), and adds a Firefox enterprise policy.

## Windows (PowerShell as Administrator)

```powershell
irm {{ v.http_base }}/install/windows.ps1 | iex
# remove again:
& ([scriptblock]::Create((irm {{ v.http_base }}/install/windows.ps1))) -Uninstall
```

Imports the root into `LocalMachine\Root`, the intermediate into `LocalMachine\CA` (both after
checking thumbprints) and turns on Firefox's `ImportEnterpriseRoots` policy.

## Other places that keep their own trust store

| Software | How |
|---|---|
| Docker containers (Debian-based) | `COPY root.crt /usr/local/share/ca-certificates/notario.crt` + `RUN update-ca-certificates` |
| Alpine containers | same path, `apk add ca-certificates && update-ca-certificates` |
| Python `requests` | `export REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt` (system bundle) |
| Node.js | `export NODE_EXTRA_CA_CERTS=/path/to/root.crt` |
| Java | `keytool -importcert -cacerts -alias notario -file root.crt -noprompt` (password `changeit`) |
| Rust `reqwest`/`rustls` | use `rustls-native-certs` / `rustls-platform-verifier`, or add `root.crt` as a root explicitly |
| Android | Settings → Security → Install CA certificate (user store; apps must opt in) |
| iOS/macOS | open `root.crt`, install the profile, then enable full trust (iOS: Settings → General → About → Certificate Trust Settings) |
| OPNsense / pfSense | System → Trust → Authorities → add `root.crt` (tick "trust store" on OPNsense) |
