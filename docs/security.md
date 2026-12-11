# Security notes

- The root key is encrypted with PBKDF2-SHA256 (600k iterations) and AES-256-CBC as
  PKCS#8, readable by OpenSSL. It is only needed to sign or revoke intermediates.
- **The intermediate key and `master.key` live in the data dir**, mode 0600, which is 0700.
  Anyone who can read them can issue certificates that every client trusts. Name
  constraints (`--permit-dns`) limit the damage if they leak. With the key on a
  [PKCS#11 token](deployment.md#keys-on-a-hardware-token-pkcs11), a copy of the data dir no longer signs. An
  attacker on the running server still can, while the token is plugged in and the PIN is
  readable.
- **Timestamp authority:** `/tsa` is public and signs any SHA-2 hash it is sent, which is
  what a TSA does. Requests are at most 4 KiB, must be strict DER, and are parsed before
  anything is signed (the parser is fuzzed). Signing runs at most `tsa.max_concurrent` at a
  time. The TSA key can only sign timestamps: its certificate's only extended key usage is
  `timeStamping`, marked critical.
- **Audit log:** a hash chain, checkpointed hourly with a timestamp from Notario's own TSA, and
  each event's hash goes to the SIEM. Someone with write access to the database can rewrite the
  chain itself; the SIEM's copies and the timestamped checkpoints are what show it (`notario-server
  audit verify`, see [Monitoring](monitoring.md#a-tamper-evident-audit-log)).
- **OCSP responder:** `/ocsp` is public, like the CRL. Requests are at most 4 KiB and 10
  certificates, must be strict DER, and are parsed before anything is looked up or signed (the
  parser is fuzzed). Signing runs at most `ocsp.max_concurrent` at a time, and answers to
  requests without a nonce are cached. The responder key can only sign OCSP answers (its only
  extended key usage is `OCSPSigning`); its certificate is `ocsp-nocheck`, so keep it short-lived.
- **Managed signing keys:** a key sealed in the database opens only with `master.key` and only
  under its own name (the name is the AES-GCM associated data). The certificate row is marked
  not exportable, and every download path (`key.pem`, PFX, the ZIP bundle, API and web) checks
  it. Only administrators create, change or retire keys.
- **Signing API:** the `sign` scope is never part of `*`; a token must also be granted the key
  (its team's keys, or a list). The server only ever sees a digest, never the file. With
  approval on, a second person signs off each digest, and nobody decides their own request
  (nor the requests of a token they made). Every signature, request and decision is audited
  with the digest and file name. Request bodies are capped at 8 KiB, digests must have the
  exact length, and text fields are bounded and refuse control characters.
- **Single sign-on:** only RS256 id_tokens are accepted (`none` and HMAC are refused), with
  `iss`, `aud`/`azp`, `exp`, `iat` and `nonce` checked; the userinfo `sub` must match.
  `state` is single-use, expires after 10 minutes and is bound to the browser that started the
  login. Answers from the provider are size-limited and redirects are not followed. The
  provider's TLS certificate must chain to this CA's root, the built-in roots or `oidc.ca_file`.
  MFA is the provider's job (Authelia: `authorization_policy: two_factor`).
- **Web UI:** argon2 passwords, HttpOnly + Secure + SameSite cookies, and per-session CSRF
  tokens. The API uses bearer tokens, stored hashed. Failed logins are rate limited per client
  IP (20, then one every 15 s) and per user name (10, then one a minute); the server answers
  `429` and audits the refusal.
- **Users and teams:** permissions are rebuilt from the database on every request, so disabling
  a user or changing a role takes effect at once. Certificates outside a user's teams answer
  `404`, so they can't be probed. Refusals are audited as `access.denied`, and team members'
  view of the audit log hides refusals about certificates outside their teams.
- **API tokens:** give each machine its own token with only the scopes and names it needs. A
  token restricted to `*.k8s.lan` can't see, renew, revoke or download anything else, and its
  name constraints are checked on the final certificate (CSR SANs and renewals included). Tokens
  created before scopes existed keep full access. Refusals are audited as `token.denied`. A team
  token is checked against its team on every call as well.
- **SSH certificates:** only administrators grant logins other than a user's own name (team
  SSH principals). User certificates go to people only; `*` tokens have neither SSH scope.
  Serials are random 63-bit numbers. sshd refuses every certificate if the KRL file is
  missing, so fetch it before pointing `RevokedKeys` at it.
- **Command-line sessions:** the device code the CLI polls with is 32 random bytes and only
  its hash is kept; the token is handed out once and stored hashed, in the same table as web
  sessions, so it ends with them. A CLI token is never accepted as a web cookie, nor a cookie
  as an API token. At most 5 logins wait per client address (1,000 in total). The approval page
  shows where the request came from, because a user code can be phished like a link.
- **Endpoint scanner:** it accepts any certificate when probing (it only reports what it sees)
  and connects only to names from issued certificates and entries an admin added.
- **ACME:** EAB is required by default, the server checks identifiers against
  `allowed_suffixes`, and IP identifiers must be private. Accounts registered with a team's EAB
  key are also limited to the team's names (`rejectedIdentifier` otherwise), and their
  certificates to the team's maximum validity. Deleting an EAB key or a team deactivates the
  accounts registered with it. Keep `require_eab = true` when you use teams: accounts without
  EAB are global.
- **Notifications:** team admins can only point webhooks at `notify.webhook_allowed_hosts`, since
  the server sends these requests from inside the network. Redirects are not followed, and
  webhook URLs (which often hold a secret) are shown only as scheme and host in logs and the
  audit log.
- **Not implemented yet:**
  - The tls-alpn-01 challenge.
  - Passkeys / WebAuthn (two-factor login is TOTP).
