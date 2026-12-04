# Deployment

## Docker

```sh
mkdir -p deploy/data && sudo chown 10001 deploy/data
docker compose -f deploy/docker-compose.yml run --rm notario init --hostname ca.lan
# sign deploy/data/intermediate.csr offline, copy intermediate.crt + root.crt into deploy/data/, then:
docker compose -f deploy/docker-compose.yml run --rm notario import-intermediate \
  --cert /var/lib/notario/intermediate.crt --root /var/lib/notario/root.crt
docker compose -f deploy/docker-compose.yml up -d
```

The image also contains `notario` for Linux and Windows. They are offered at
`https://ca.lan/install` → Tools, and the installers' `--cli` / `-Cli` install them.

## systemd

`deploy/notario-server.service` runs as an unprivileged `notario` user with
`CAP_NET_BIND_SERVICE` and a strict sandbox.

## Keys on a hardware token (PKCS#11)

The intermediate key can live on a PKCS#11 token instead of in `intermediate.key`: a YubiKey
(`libykcs11`), a TPM (`libtpm2_pkcs11`), an HSM, or SoftHSM2 for testing. The key is generated
on the token as sensitive and non-extractable. Notario only asks the token to sign, so a
stolen data directory or backup can't issue certificates.

```sh
printf '%s\n' "$PIN" > /etc/notario/pkcs11-pin && chmod 600 /etc/notario/pkcs11-pin
notario-server --data-dir /var/lib/notario init --hostname ca.lan \
  --pkcs11-module /usr/lib/x86_64-linux-gnu/libykcs11.so --pkcs11-token "YubiKey PIV #12345678" \
  --pkcs11-pin-file /etc/notario/pkcs11-pin        # key label: --pkcs11-key-label (notario-intermediate)
# then sign intermediate.csr offline and import-intermediate as usual
```

`init` writes the choice to `config.toml`:

```toml
[keys.intermediate]
backend = "pkcs11"
module = "/usr/lib/x86_64-linux-gnu/libykcs11.so"
token_label = "YubiKey PIV #12345678"
key_label = "notario-intermediate"
pin_file = "/etc/notario/pkcs11-pin"     # or NOTARIO_PKCS11_PIN, NOTARIO_PKCS11_PIN_FILE, systemd credential notario-pkcs11-pin
```

- **Key types:** ECDSA P-256 and P-384 (default `--key-type ecdsa-p384`) and RSA ≥ 2048. Hashing
  is done by Notario; the token does plain `CKM_ECDSA` / `CKM_RSA_PKCS`, which every token supports.
- **Existing key pairs:** to use a key created with the token's own tools, set `key_label` to its
  label. Both halves must carry it, because the public key is read to build certificates.
- **Moving a running CA to a token** means a new intermediate. Follow the intermediate
  rotation steps under [Operations](operations.md): `init --pkcs11-…` into a new data dir, sign it
  offline, then switch over. Clients don't notice, because they trust the root.
- **Backups** don't contain the key. `backup` says so. If you lose the token, you rotate the
  intermediate.
- **Docker:** pass the device and the module into the container, e.g. `devices: ["/dev/bus/usb"]`
  and a volume with the module. A YubiKey over PC/SC also needs `pcscd`, either on the host with
  its socket mounted, or in the container.
- If the token is unplugged, signing fails and the error says so. Each later signature looks
  the token up again by its label. If the module doesn't notice the token coming back, restart
  the server.
