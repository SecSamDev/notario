# SSH certificates

Notario runs two SSH certificate authorities:

| CA | Fingerprint | Trusted by |
|---|---|---|
| user CA | `{{ v.ssh_user_fp }}` | servers (`TrustedUserCAKeys`): people log in with a short-lived certificate instead of a key in `authorized_keys` |
| host CA | `{{ v.ssh_host_fp }}` | clients (`@cert-authority` in `known_hosts`): no first-use prompt, no "host key changed" after a reinstall |

Public files, no login needed: `{{ v.http_base }}/ssh/user_ca.pub`, `{{ v.http_base }}/ssh/host_ca.pub`,
`{{ v.http_base }}/ssh/known_hosts` (the `@cert-authority` line) and `{{ v.http_base }}/ssh/krl`
(revoked certificates, for sshd's `RevokedKeys`).

## Log in to servers (people)

```sh
notario login --server {{ v.https_base }} --web   # once; approve the code in the browser
notario ssh login                                   # key ~/.ssh/notario_ed25519 + its -cert.pub
ssh -i ~/.ssh/notario_ed25519 deploy@web1.lan
```

- `notario ssh login` creates `~/.ssh/notario_ed25519` if it is missing (`--key` uses another
  key), asks the server for a certificate and writes `<key>-cert.pub`, which `ssh` picks up by
  itself. `--agent` also loads both into ssh-agent until the certificate expires.
- The certificate lasts {{ v.ssh_user_hours }} hours (`--hours`, up to {{ v.ssh_user_max_hours }}). Run it again
  when it expires; the session from `notario login --web` lasts longer.
- **Login names (principals):** your user name, plus the SSH principals of every team where you
  are an operator or admin. Administrators set them on the team page. `--principal deploy` asks
  for fewer.
- Without the CLI: the web UI's **SSH** page signs a pasted public key, and lists and revokes
  your certificates.
- API tokens can't get user certificates: they are for people.

## Server setup (trust the user CA)

```sh
curl -fsS {{ v.http_base }}/ssh/user_ca.pub -o /etc/ssh/notario_user_ca.pub
curl -fsS {{ v.http_base }}/ssh/krl -o /etc/ssh/notario.krl        # BEFORE sshd points at it
cat > /etc/ssh/sshd_config.d/notario.conf <<'CONF'
TrustedUserCAKeys /etc/ssh/notario_user_ca.pub
RevokedKeys /etc/ssh/notario.krl
CONF
sshd -t && systemctl reload ssh     # or sshd
```

- A missing or unreadable `RevokedKeys` file makes sshd refuse **every** key. Fetch it first,
  and refresh it regularly (a timer, hourly); keep the old file when a download fails.
- The login name must be one of the certificate's principals. To map principals to accounts
  differently, use `AuthorizedPrincipalsFile /etc/ssh/principals/%u`.
- Existing `authorized_keys` keep working; nothing is removed.

## Host certificates (servers prove who they are)

Needs the `ssh-host` scope: team operators and admins have it for the team's names; API tokens
only when it is named (`--scope ssh-host`; `*` does not include it). Valid {{ v.ssh_host_days }} days by default.

```sh
jq -n --rawfile k /etc/ssh/ssh_host_ed25519_key.pub '{public_key: $k, names: ["web1.lan"]}' |
  curl -fsS -H "Authorization: Bearer $NOTARIO_TOKEN" -H 'Content-Type: application/json' -d @- \
    {{ v.https_base }}/api/v1/ssh/host | jq -r .certificate > /etc/ssh/ssh_host_ed25519_key-cert.pub
echo 'HostCertificate /etc/ssh/ssh_host_ed25519_key-cert.pub' >> /etc/ssh/sshd_config.d/notario.conf
```

Every name must be allowed by one team or token. Clients then trust it with:

```sh
curl -fsS {{ v.http_base }}/ssh/known_hosts >> /etc/ssh/ssh_known_hosts   # or ~/.ssh/known_hosts
```

## Revoke

`notario ssh revoke <serial>` (or the web page, or `POST /api/v1/ssh/certs/{serial}/revoke`).
The KRL at `/ssh/krl` lists it at once; servers refuse the certificate after their next KRL
download. People can revoke their own user certificates; host certificates need `ssh-host` for
their names; administrators can revoke anything. `notario ssh list` shows what you have.
