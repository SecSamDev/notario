# Monitoring

## Prometheus metrics

Notario serves Prometheus metrics on its own plain-HTTP listener, off by default and never on
the public ports:

```toml
[metrics]
enabled = true
listen = "127.0.0.1:9469"                       # 0.0.0.0:9469 in Docker, with the port published
bearer_token_file = "/etc/notario/metrics-token" # optional; or NOTARIO_METRICS_TOKEN
```

```yaml
scrape_configs:
  - job_name: notario
    authorization: { credentials_file: /etc/prometheus/notario-token }
    static_configs: [{ targets: ["ca.lan:9469"] }]
```

| Metric | What |
|---|---|
| `notario_build_info{version,key_backend}` | Version, and whether the intermediate key is a `file` or on `pkcs11` |
| `notario_certificates{state}` | active, expiring (30 days), expired, revoked |
| `notario_certificates_expiring{days}` | Active certificates expiring within each `notify.expiry_days` |
| `notario_external_certificates_expiring{days}` | Certificates from other CAs, not muted, expiring (or expired) within each `notify.expiry_days` |
| `notario_crl_next_update_timestamp_seconds`, `notario_crl_this_update_timestamp_seconds`, `notario_crl_number` | The current CRL |
| `notario_ca_not_after_timestamp_seconds{ca}` | Expiry of `root`, `intermediate` and the `server`'s own certificate |
| `notario_endpoints{status}` | Unmuted endpoints by last scan result (`pending` = not scanned yet) |
| `notario_endpoint_last_scan_timestamp_seconds` | Last endpoint scan |
| `notario_certificates_issued_total{kind,profile,source}` | Certificates signed since start |
| `notario_timestamps_total{outcome}` | RFC 3161 requests answered: `granted`, or the refusal (`badAlg`, `badDataFormat`, `unacceptedPolicy`, `systemFailure`, …). See [Timestamp authority](timestamping.md) |
| `notario_signatures_total{outcome}` | Signing API requests: `signed`, `pending`, `denied`, `refused`, `expired`, `failed`. See [Managed signing keys](code-signing.md) |
| `notario_signing_duration_seconds{op}`, `notario_signing_errors_total{op}` | Signing latency and failures (`leaf`, `crl`, `ocsp`, …). A slow or failing token shows here |
| `notario_ocsp_responses_total{status}` | OCSP answers: `good`, `revoked`, `unknown` per certificate asked about, `cached`, or the error status. See [Revocation](revocation.md) |
| `notario_audit_chain_ok`, `notario_audit_chain_verified_timestamp_seconds` | Whether the last audit log verification found the hash chain intact, and when it ran (below) |
| `notario_audit_events_total{action,outcome}` | Every audit event: logins, refusals, revocations, `notify.failed`, … |
| `notario_acme_errors_total{type}` | ACME errors by RFC 8555 type |
| `notario_http_requests_total{area,code}` | Responses by area (`api`, `acme`, `web`, `public`) and status class |
| `notario_audit_forward_lag_events`, `notario_audit_forward_connected` | Audit events not yet sent to the SIEM, and whether the forwarder is connected (only with `[audit.forward]`) |
| `notario_audit_forward_sent_total`, `notario_audit_forward_errors_total{stage}` | Events sent to the SIEM, and failures (`connect`, `tls`, `write`, `db`) |

Gauges are read from the database at every scrape. Counters start at zero when the server
starts. Times are Unix timestamps, so alerts subtract `time()`:

```yaml
groups:
  - name: notario
    rules:
      - alert: NotarioCrlStale
        expr: notario_crl_next_update_timestamp_seconds - time() < 2 * 3600
      - alert: NotarioIntermediateExpiring
        expr: notario_ca_not_after_timestamp_seconds{ca="intermediate"} - time() < 180 * 86400
      - alert: NotarioEndpointProblems
        expr: sum(notario_endpoints{status!~"ok|pending"}) > 0
        for: 1h
      - alert: NotarioSigningErrors
        expr: increase(notario_signing_errors_total[15m]) > 0
      - alert: NotarioNotificationsFailing
        expr: increase(notario_audit_events_total{action="notify.failed"}[1d]) > 0
      - alert: NotarioAuditForwardStuck
        expr: notario_audit_forward_lag_events > 0
        for: 15m
```

## Forwarding the audit log to a SIEM

Notario can send every audit event to a SIEM as it happens, as RFC 5424 syslog over TLS with
octet counting (RFC 5425, usually port 6514). That includes events written by CLI commands.
A copy outside the CA host survives if the CA host is broken or compromised, and lets the
SIEM alert on refusals, revocations or logins.

```toml
[audit.forward]
enabled = true
target = "siem.lan:6514"
ca_file = "/etc/notario/siem-ca.pem"        # the receiver's CA, if Notario's root did not sign it
# server_name = "siem.lan"                  # name on the receiver's certificate; default: host of target
# client_cert_file = "/etc/notario/siem-client.pem"   # if the receiver requires a client certificate
# client_key_file  = "/etc/notario/siem-client.key"
# tls = false                               # plain TCP, for a relay on the same host only
```

Each event is one message: facility `log audit`, severity info (ok), notice (denied) or
warning (failed), APP-NAME `notario` and MSGID the action. The body is JSON with flat ECS
keys:

```
<110>1 2026-12-02T20:50:31Z ca.lan notario 1311046 cert.issue - {"@timestamp":"2026-12-02T20:50:31Z","event.action":"cert.issue","event.dataset":"notario.audit","event.id":"128","event.kind":"event","event.module":"notario","event.outcome":"success","host.name":"ca.lan","message":"cert.issue by token:e2e on 434c51cce698e0de9193f0848d43f0f1: ok","notario.actor":"token:e2e","notario.detail":{"cn":"fwd.lan","profile":"tls-server","source":"api"},"notario.outcome":"ok","notario.target":"434c51cce698e0de9193f0848d43f0f1","service.name":"notario","service.version":"0.4.0","source.ip":"127.0.0.1","user.name":"e2e"}
```

- **Nothing is lost while the SIEM is down.** The audit table is the outbox: the server sends
  the events after the last one written to the receiver, and retries with backoff (a single
  warning in the log). Delivery is at least once, so after a reconnect a few events may arrive
  twice; `event.id` tells them apart. Syslog has no acknowledgements, so a batch written just
  as the receiver crashes can be lost; the database stays the record.
- **The first start begins after the newest event**, so enabling it does not send the whole
  history. `notario-server audit forward-cursor` shows how many events are waiting;
  `--set 0` sends again everything still in the database (`--set N` from event N + 1).
- **usiemd:** enable `[syslog] tls = "0.0.0.0:6514"`, copy usiemd's `<data_dir>/tls/ca.pem` to
  `ca_file`, and use a target name that is in usiemd's `api.names`. If usiemd sets
  `tls_client_ca`, issue a client certificate with `usiemd node issue notario`. Rules can match
  `event.dataset:notario.audit`.
- **rsyslog / syslog-ng / other SIEMs:** any RFC 5425 receiver works (rsyslog `imtcp` with the
  `gtls` stream driver, syslog-ng `syslog(transport(tls))`).
- In Docker, mount `ca_file` (and the client certificate) into the container.

## A tamper-evident audit log

Since 0.8 the audit log is a hash chain: each event's `hash` is SHA-256 over the previous event's
hash and the event itself. Changing, inserting or deleting an event breaks the chain from there.
Someone who can write to the database could recompute the whole chain, so two copies are kept
outside it:

- **Every forwarded event carries its hash** as `notario.hash`. The SIEM's copy shows what the
  database said at the time.
- **Every hour a checkpoint** records the newest event's id and hash, timestamped by Notario's
  own [TSA](timestamping.md) when it is set up, and logs it as an `audit.checkpoint` event (so the
  SIEM gets it too). A checkpoint that names an event the log no longer has, or a different one,
  shows the end of the log was cut or rewritten.

`notario-server audit verify [--json]` walks the chain from the oldest event kept and checks
every checkpoint and its timestamp, and exits non-zero if anything is wrong. The server runs it
daily: the result is on the **Audit** page (for administrators) and in `notario_audit_chain_ok`.
`notario-server audit checkpoint` makes a checkpoint now.

- **Retention** deletes from the front of the log and remembers the last deleted event's hash, so
  what is kept still verifies.
- **Upgrading from 0.7:** events written before 0.8 are added to the chain at the first start. The
  chain only proves what happened after that.
- **SIEM rules worth having:** an `audit.checkpoint` every hour (alert when they stop), and a
  `notario.hash` that never changes for the same `event.id`.
- A checkpoint timestamped under an earlier intermediate doesn't verify against the current one
  and is reported; keep the old intermediate's certificate to check those by hand.
