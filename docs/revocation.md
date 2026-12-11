# Revocation: CRL and OCSP

When a certificate is revoked (web UI, `notario revoke`, the API or ACME), Notario publishes
that two ways:

- **The CRL** at `http://<ca>/crl/intermediate.crl`: one signed list of every revoked
  certificate that hasn't expired. Every certificate names it (CRL distribution point). It is
  re-signed on each revocation and every `[crl] refresh_hours`.
- **An OCSP responder** at `http://<ca>/ocsp` (RFC 6960), once you set it up: clients ask
  about one certificate and get a signed `good`, `revoked` or `unknown`. New certificates name
  it in their Authority Information Access extension.

Both are plain HTTP on purpose. Clients fetch them while checking a TLS chain, and the answers
are signed, so TLS would add nothing but a loop.

## Who checks what

| Client | Checks |
|---|---|
| Windows (CryptoAPI: Edge, Chrome on Windows, .NET, signtool, PowerShell) | OCSP when the certificate names a responder, else the CRL. Caches answers until their next update |
| Firefox | OCSP for the leaf, by default for certificates of a user-installed root too |
| Chrome and Edge on Linux/macOS | Neither for private roots (CRLSets cover public CAs only) |
| OpenSSL, curl, Python, Go | Neither by default. `openssl verify -crl_check`, nginx `ssl_crl` / `ssl_ocsp` and similar turn them on |
| nginx, Apache (as servers) | Staple the OCSP answer for their own certificate when asked (below) |
| OpenSSH | Neither: SSH certificates use the KRL (see [SSH](ssh.md)) |

So for browsers and Windows the OCSP responder is what makes a revocation take effect within
hours. Without it, most clients keep trusting a revoked certificate until it expires.

## Setting up the OCSP responder

```sh
notario-server ocsp init                        # ECDSA P-256 key, sealed in ocsp.key (or on the intermediate's token)
notario-server ocsp init --key-type rsa3072     # or ecdsa-p384, rsa4096
notario-server ocsp init --file                 # a sealed file even if the intermediate is on a token
notario-server ocsp init --days 365             # at most 730
```

Then restart the server. `ocsp init` works like `tsa init` (see
[Timestamp authority](timestamping.md#setting-it-up)):

- **The key follows the intermediate:** sealed with `master.key` in `ocsp.key`, or generated on
  the intermediate's PKCS#11 token as `notario-ocsp-<date>` and recorded as `[keys.ocsp]`.
- **The certificate** is a delegated responder certificate from the intermediate: the extended
  key usage `OCSPSigning` and the `id-pkix-ocsp-nocheck` extension, which tells clients not to
  check the responder's own certificate for revocation (they couldn't: it would need itself).
  That is also why it is short-lived: one year by default. It is written to `ocsp.crt`, served
  at `http://<ca>/ca/ocsp.crt`, and listed on the **Certificates** page with the profile
  `ocsp-signing`, so it gets expiry notifications. Only `ocsp init` issues one.
- **Rotation:** `ocsp init --replace` makes a new key and certificate and keeps the old files as
  `ocsp.key.old-<serial>` and `ocsp.crt.old-<serial>`. Restart the server. Answers signed by
  the old key expire within `validity_hours`. The jobs log a warning 30 days before the
  certificate expires.
- `notario-server status` shows the responder, and `backup` includes `ocsp.key` and `ocsp.crt`.

**Only certificates issued after the restart name the responder.** Older ones still work over
the CRL; the responder answers for them too when asked directly (`openssl ocsp -url`). Renew
them to add the URL, or wait for their next renewal.

## What the responder answers

- **`good`** for a certificate in the inventory that is not revoked, **`revoked`** with the time
  and reason for one that is, and **`unknown`** for a serial the CA never issued or a request
  naming another issuer.
- Each answer is valid for `[ocsp] validity_hours` (4 by default). A client may cache it that
  long, so that is how long a revocation can go unseen. Shorter means fresher answers and more
  requests.
- **Clocks:** a client whose clock is ahead by more than `validity_hours` sees every answer as
  expired, and falls back to the CRL (valid for `[crl] validity_hours`, 7 days by default). On
  Windows, `certutil -verify -urlfetch` then shows `Expired "OCSP"`. Seen on a VM whose clock was 7
  hours fast; raise `validity_hours` if your clients drift.
- **Requests** may be `POST /ocsp` (`application/ocsp-request`) or `GET /ocsp/<base64>`. A request
  is at most 4 KiB, asks about at most 10 certificates, and must be strict DER. Anything else
  gets `malformedRequest`.
- **Nonces** (RFC 8954) are echoed. Answers to requests without one are the same for everyone:
  they are cached by request until half their validity has passed, and GET answers carry
  `Cache-Control: max-age` so HTTP caches can keep them. A revocation clears the cache at once.
- **Metrics:** `notario_ocsp_responses_total{status}` counts answers by status (`good`,
  `revoked`, `unknown`, `cached`, or the error status), and signing time is in
  `notario_signing_duration_seconds{op="ocsp"}`.

- **The intermediate is not checked:** it carries no CRL or OCSP URL, because the root's CRL is
  made offline (`notario root crl`). Windows reports its revocation status as unknown
  (`CRYPT_E_NO_REVOCATION_CHECK`) and accepts the leaf; a client that demands a check for every
  certificate in the chain would not.

## OCSP stapling

A server that staples sends the OCSP answer for its own certificate in the TLS handshake, so
clients needn't ask the responder. nginx:

```nginx
ssl_stapling on;
ssl_stapling_verify on;
ssl_trusted_certificate /etc/ssl/homelab/chain.pem;   # the root and the intermediate
resolver 10.0.0.1;                                    # to resolve the responder's name
```

The endpoint scanner shows which servers staple (**OCSP stapled** on the Endpoints page,
`ocsp_stapled` in the API).

## Checking by hand

```sh
openssl ocsp -issuer intermediate.crt -cert wiki.lan.crt -url http://<ca>/ocsp -CAfile root.crt
openssl crl -in <(curl -s http://<ca>/crl/intermediate.crl) -inform DER -noout -text
certutil -verify -urlfetch wiki.lan.cer      # Windows: shows the OCSP and CRL checks
```

## The CRL

- **Issuing distribution point:** the CRL carries a critical Issuing Distribution Point with
  `onlyContainsUserCerts`. It names this server's CRL URL plus every other CRL URL found in
  certificates that haven't expired (up to 8), so certificates issued under an earlier host name
  still match it. Strict clients ignore a CRL whose distribution point doesn't match the
  certificate's.
- **Invalidity date:** a revocation for `key-compromise` can say when the key was compromised
  (`notario revoke --compromised-at`, `compromised_at` in the API, the field on the
  certificate page). It is written to the CRL entry as the invalidity date. Signatures made
  after that time, even before the revocation, should not be trusted.
- Expired certificates drop out of the CRL a day after they expire.
