# Using a certificate in common services

Files from the API/CLI: `name.crt` (leaf), `name.fullchain.crt` (leaf + intermediate),
`name.key` (private key), `chain.crt` (intermediate). Serve the **full chain**.

## nginx

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name wiki.lan;
    ssl_certificate     /etc/ssl/homelab/wiki.lan.fullchain.crt;
    ssl_certificate_key /etc/ssl/homelab/wiki.lan.key;
    location / { proxy_pass http://127.0.0.1:8080; }
}
```

If the CA runs an OCSP responder (`/api/v1/ca` lists `urls.ocsp`), staple its answer so clients
needn't ask it: add `ssl_stapling on; ssl_stapling_verify on;`, a `resolver`, and
`ssl_trusted_certificate` pointing at the root and intermediate.

## Apache httpd

```apache
SSLEngine on
SSLCertificateFile    /etc/ssl/homelab/app.lan.fullchain.crt
SSLCertificateKeyFile /etc/ssl/homelab/app.lan.key
```

## Caddy (static files instead of ACME)

```caddyfile
app.lan {
    tls /etc/ssl/homelab/app.lan.fullchain.crt /etc/ssl/homelab/app.lan.key
    reverse_proxy localhost:8080
}
```

## Traefik (file provider)

```yaml
tls:
  certificates:
    - certFile: /certs/app.lan.fullchain.crt
      keyFile: /certs/app.lan.key
```

## Rust: axum + rustls

```toml
axum-server = { version = "0.9", features = ["tls-rustls"] }
```

```rust
let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(
    "certs/wiki.lan.fullchain.crt",
    "certs/wiki.lan.key",
).await?;
axum_server::bind_rustls("0.0.0.0:8443".parse()?, tls)
    .serve(app.into_make_service())
    .await?;
```

To pick up a renewed certificate without a restart, call `tls.reload_from_pem_file(...)` from
a timer or a SIGHUP handler. For a Rust *client* that talks to homelab services, trust the
system store (`rustls-platform-verifier` or `rustls-native-certs`) after installing the root.

## Go

```go
http.ListenAndServeTLS(":8443", "app.lan.fullchain.crt", "app.lan.key", handler)
```

## Node.js

```js
https.createServer({ cert: fs.readFileSync('app.lan.fullchain.crt'), key: fs.readFileSync('app.lan.key') }, app).listen(8443);
```

## Python (uvicorn)

```sh
uvicorn app:app --host 0.0.0.0 --port 8443 --ssl-certfile app.lan.fullchain.crt --ssl-keyfile app.lan.key
```

## Docker Compose

```yaml
services:
  app:
    image: nginx:stable
    volumes:
      - ./certs/app.lan.fullchain.crt:/etc/nginx/certs/fullchain.crt:ro
      - ./certs/app.lan.key:/etc/nginx/certs/key.pem:ro
```

## Windows / IIS

Download the PFX (web UI or `POST /certificates/{serial}/pfx`), then
`Import-PfxCertificate -FilePath app.pfx -CertStoreLocation Cert:\LocalMachine\My -Password (Read-Host -AsSecureString)`
and bind it to the site in IIS Manager.

## OPNsense web GUI (manual)

System → Trust → Certificates → Import: paste the leaf, the key, and pick the homelab
intermediate as CA (import the intermediate under Authorities first). Then select it in
System → Settings → Administration. ACME is easier: see `acme.md`.

## Proxmox VE

```sh
pvenode cert set app.lan.fullchain.crt app.lan.key --force --restart
```

## Mutual TLS (client certificates)

Issue `tls-client` certificates for clients, and make the server require them, e.g. nginx:

```nginx
ssl_client_certificate /etc/ssl/homelab/chain-with-root.pem;   # {{ v.http_base }}/ca/chain.pem
ssl_verify_client on;
```
