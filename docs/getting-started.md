# Getting started

Notario needs two machines: an offline one for the root CA, and the server that runs the
intermediate CA, the web UI, the API and ACME. The steps below build from source and run the
server directly; to run it in Docker instead, follow steps 1, 2 and 4 here and
[Deployment → Docker](deployment.md#docker) for the server.

## 1. Build

```sh
cargo build --release
# binaries: target/release/{notario,notario-server}
```

## 2. Create the root, on an offline machine

Use a machine without network access, and keep the `root/` directory on an encrypted USB
stick (make two copies).

```sh
notario root init --dir ./root --cn "Homelab Root CA" --org Homelab
# asks for a passphrase (≥ 12 chars); writes root/root.key (encrypted) and root/root.crt
```

## 3. Initialise the server

```sh
notario-server --data-dir /var/lib/notario init --hostname ca.lan --extra-name 10.0.0.2
# prints the web UI admin password and writes intermediate.csr
```

Add `--encrypt-key` to protect the intermediate key with a passphrase. The server then reads
the passphrase from `NOTARIO_KEY_PASSPHRASE`, `NOTARIO_KEY_PASSPHRASE_FILE` or the systemd
credential `notario-key-passphrase`. Or keep the key on a hardware token: see
[Keys on a hardware token](deployment.md#keys-on-a-hardware-token-pkcs11).

## 4. Sign the intermediate, on the offline machine

```sh
notario root sign-intermediate --dir ./root --csr intermediate.csr --out intermediate.crt
# optional name constraints: --permit-dns lan --permit-dns internal --permit-ip 10.0.0.0/8
```

## 5. Import it and start the server

```sh
notario-server --data-dir /var/lib/notario import-intermediate --cert intermediate.crt --root root.crt
notario-server --data-dir /var/lib/notario serve
```

The server issues its own HTTPS certificate for `ca.lan` (+ extra names) and renews it.
Point DNS for `ca.lan` at the server.

## 6. Trust the root on every machine

```sh
curl -fsSL http://ca.lan/install/linux.sh | sudo sh            # Linux
irm http://ca.lan/install/windows.ps1 | iex                     # Windows, elevated PowerShell
```

To install the `notario` CLI as well, add `--cli` (Linux, into `/usr/local/bin`) or `-Cli`
(Windows, into `C:\Program Files\notario` and the `PATH`):

```sh
curl -fsSL http://ca.lan/install/linux.sh | sudo sh -s -- --cli
& ([scriptblock]::Create((irm http://ca.lan/install/windows.ps1))) -Cli
```

The CLI is downloaded over HTTPS, checked against the root the script just verified. The server
must offer it at `/downloads` (the Docker image does).

These scripts are fetched over plain HTTP because nothing is trusted yet. They refuse a root
whose fingerprint differs from the one built into the script. For extra safety, compare the
fingerprint against `notario-server status` on the server. The `/install` page also has
manual downloads and the uninstall commands.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/install-dark.png">
  <img alt="The install page: the Linux and Windows installer commands, the pinned root fingerprint, and downloads" src="images/install-light.png">
</picture>

## 7. Get certificates

- **Web UI:** `https://ca.lan/certs/new`. See [The web UI](web-ui.md) for a tour.
- **CLI:**
  ```sh
  notario login --server https://ca.lan --web       # approve in the browser (see below)
  notario login --server https://ca.lan --token notario_…        # or: a token from the "API tokens" page
  notario issue wiki.lan --san 10.0.0.5 --out ./certs
  notario issue "Homelab Code Signing" --profile code-signing --org Homelab --pfx-password … --out ./signing
  ```
- **ACME:** create an EAB key on the ACME page and use `https://ca.lan/acme/directory`. Recipes
  for Caddy, Traefik, certbot, acme.sh, lego, OPNsense, pfSense and cert-manager are at
  `https://ca.lan/docs/acme`.
- **Claude Code skill:**
  ```sh
  curl -fsSL http://ca.lan/skill/notario.zip -o /tmp/s.zip && unzip -o /tmp/s.zip -d ~/.claude/skills/
  ```
