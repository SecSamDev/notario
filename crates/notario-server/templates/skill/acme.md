# ACME: automatic certificates

The CA speaks ACME (RFC 8555), the protocol Let's Encrypt uses, so most software can obtain
and renew certificates by itself.

- Directory URL: `{{ v.acme_directory }}`
- Challenges: `http-01` (the CA fetches `http://<name>/.well-known/acme-challenge/<token>` on
  port 80) and `dns-01` (`_acme-challenge.<name>` TXT record; required for wildcards).
- External Account Binding (EAB) required: **{{ v.eab_required }}**. Create a key pair
  (Key ID + HMAC key) on the web UI's **ACME** page, one per client.
- **Team keys:** an EAB key can belong to a team (team admins create them for their own teams).
  Accounts registered with it can only order the team's names, and their certificates are
  capped to the team's maximum validity. Deleting the key, or the team, deactivates those
  accounts: the client then needs a new key and a new account.
- Allowed names: {{ v.allowed_suffixes }}
- Certificates last {{ v.acme_days }} days; clients renew at about two thirds of the lifetime.

The client machine must trust the root CA first (it talks HTTPS to the ACME server), see
`trust.md`.

## Caddy

```caddyfile
{
    acme_ca {{ v.acme_directory }}
    acme_ca_root /etc/ssl/certs/notario.crt      # or install the root system-wide
    acme_eab {
        key_id  <KEY_ID>
        mac_key <HMAC_KEY>
    }
}

wiki.lan {
    reverse_proxy localhost:8080
}
```

## Traefik (v2/v3)

```yaml
# traefik.yml
certificatesResolvers:
  homelab:
    acme:
      caServer: {{ v.acme_directory }}
      email: admin@homelab.lan
      storage: /letsencrypt/acme.json
      eab:
        kid: <KEY_ID>
        hmacEncoded: <HMAC_KEY>
      httpChallenge:
        entryPoint: web
```

Run Traefik with `LEGO_CA_CERTIFICATES=/certs/notario.crt` (mount the root) so it trusts
the ACME server, and use `tls.certresolver=homelab` on routers.

## certbot

```sh
sudo REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt certbot certonly --standalone \
  --server {{ v.acme_directory }} \
  --eab-kid <KEY_ID> --eab-hmac-key <HMAC_KEY> \
  -d wiki.lan --agree-tos -m admin@homelab.lan --no-eff-email
```

## acme.sh

```sh
acme.sh --register-account --server {{ v.acme_directory }} --eab-kid <KEY_ID> --eab-hmac-key <HMAC_KEY> --ca-bundle /path/root.crt
acme.sh --issue --server {{ v.acme_directory }} -d nas.lan --standalone --ca-bundle /path/root.crt
```

## lego

```sh
LEGO_CA_CERTIFICATES=root.crt lego --server {{ v.acme_directory }} --eab --kid <KEY_ID> --hmac <HMAC_KEY> \
  --email admin@homelab.lan --domains app.lan --http run
```

## OPNsense (os-acme-client)

1. **System → Trust → Authorities**: add `{{ v.http_base }}/ca/root.crt`, tick "Trust store".
2. **Services → ACME Client → Settings**: enable the plugin.
3. **Accounts**: add one with ACME CA "Custom", Custom URL `{{ v.acme_directory }}`, and the
   EAB Key ID and HMAC key.
4. **Challenge Types**: "HTTP-01" with "OPNsense Web Service" (or a DNS API).
5. **Certificates**: add the firewall's name (e.g. `firewall.lan`), pick the account and
   challenge, enable auto-renewal, and set an automation to restart the web GUI.
6. **System → Settings → Administration**: select the new certificate for the web GUI.

## pfSense (acme package)

Same flow: add the root under System → Cert. Manager → CAs, then Services → Acme → Account keys
with a custom ACME server URL `{{ v.acme_directory }}` and the EAB values.

## Kubernetes cert-manager

```yaml
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata: { name: notario }
spec:
  acme:
    server: {{ v.acme_directory }}
    caBundle: <base64 of root.crt>
    privateKeySecretRef: { name: notario-account }
    externalAccountBinding:
      keyID: <KEY_ID>
      keySecretRef: { name: notario-eab, key: secret }
    solvers:
      - http01: { ingress: { ingressClassName: traefik } }
```

## Troubleshooting

- `externalAccountRequired`: the client sent no EAB. Create a key on the ACME page.
- `rejectedIdentifier`: the name is not under an allowed suffix, the IP is not private, or the
  account belongs to a team whose names don't include it (one such name refuses the whole
  order).
- `unauthorized` / "account is deactivated": the account's EAB key or team was deleted. Create a
  new EAB key and register a new account (e.g. delete the client's account directory).
- http-01 `connection` errors: the CA must reach `http://<name>:80` and resolve `<name>` with
  the same DNS the clients use. Check the firewall and the DNS records.
- dns-01: the TXT record must be visible to the CA's resolver
  ({{ v.dns_resolvers }}).
