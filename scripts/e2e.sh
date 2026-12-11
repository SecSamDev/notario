#!/usr/bin/env bash
# End-to-end test: offline root → server bootstrap → API/CLI issuance → CRL → installers → ACME.
# Usage: scripts/e2e.sh WORKDIR    (WORKDIR must be a new or disposable directory)
# Needs cargo, curl, jq, openssl, unzip. Docker is used for the installer and ACME checks
# (skipped when unavailable; SKIP_ACME=1 skips ACME). SoftHSM2 is used for the PKCS#11 checks
# (softhsm2-util on PATH, or SOFTHSM2_UTIL and SOFTHSM2_MODULE; skipped when missing).
set -euo pipefail
cd "$(dirname "$0")/.."
W=${1:?usage: scripts/e2e.sh WORKDIR}
mkdir -p "$W"
W=$(cd "$W" && pwd)
for sub in root data home out lego data-hsm softhsm data-nossh; do
  [ -e "${W:?}/$sub" ] && { echo "$W/$sub already exists; use a fresh WORKDIR" >&2; exit 1; }
done
HTTP=18080 HTTPS=18443 H01=5002
export NOTARIO_ROOT_PASSPHRASE="e2e root passphrase"
pass=0
ok() { printf '\033[32mPASS\033[0m %s\n' "$*"; pass=$((pass+1)); }
fail() { printf '\033[31mFAIL\033[0m %s\n' "$*"; exit 1; }
# `cmd | contains x` races under `set -o pipefail`: grep exits at the first match, the writer
# gets SIGPIPE and the pipeline fails although the text was there. Read everything first.
contains() { local s; s=$(cat); grep -q "$@" <<<"$s"; }

cargo build -q --workspace
BIN=$(cargo metadata --format-version 1 --no-deps | jq -r .target_directory)/debug
NOTARIO="$BIN/notario" SRV="$BIN/notario-server"
# Client binaries the server offers at /downloads (the installers' --cli fetches them).
mkdir -p "$W/downloads" && cp "$NOTARIO" "$W/downloads/notario-linux-x86_64"
export NOTARIO_DOWNLOADS_DIR="$W/downloads"
D="$W/data"

# 1. offline root + server init + sign + import
"$NOTARIO" root init --dir "$W/root" --org Homelab >/dev/null
"$SRV" --data-dir "$D" init --hostname ca.lan --extra-name 127.0.0.1 --extra-name localhost \
  --http-listen 127.0.0.1:$HTTP --https-listen 127.0.0.1:$HTTPS > "$W/init.txt"
"$NOTARIO" root sign-intermediate --dir "$W/root" --csr "$D/intermediate.csr" --out "$W/intermediate.crt" >/dev/null
"$SRV" --data-dir "$D" import-intermediate --cert "$W/intermediate.crt" --root "$W/root/root.crt" >/dev/null
openssl verify -CAfile "$W/root/root.crt" "$W/intermediate.crt" >/dev/null && ok "intermediate chains to root (openssl)" || fail "intermediate chains to root (openssl)"

# Test-only ACME settings: allow *.localhost and validate http-01 on a high port.
DNSP=15353
sed -i 's/^allowed_suffixes = \[/allowed_suffixes = ["localhost", /; s/^http01_port = 80$/http01_port = '$H01'/; s/^dns_resolvers = \[\]$/dns_resolvers = ["127.0.0.1:'$DNSP'"]/' "$D/config.toml"
grep -q '"localhost"' "$D/config.toml" && grep -q "http01_port = $H01" "$D/config.toml" && grep -q "127.0.0.1:$DNSP" "$D/config.toml" || fail "config edit"
# Metrics on their own listener, with a bearer token.
MET=19469
echo "e2e-metrics-token" > "$W/metrics-token"
printf '\n[metrics]\nenabled = true\nlisten = "127.0.0.1:%s"\nbearer_token_file = "%s"\n' $MET "$W/metrics-token" >> "$D/config.toml"

echo "e2e-password-123" | "$SRV" --data-dir "$D" user set-password admin --password-stdin >/dev/null
TOKEN=$("$SRV" --data-dir "$D" token e2e)
EAB=$("$SRV" --data-dir "$D" eab lego)
KID=$(echo "$EAB" | awk '/key id/ {print $4}')
HMAC=$(echo "$EAB" | awk '/HMAC key/ {print $4}')

"$SRV" --data-dir "$D" serve > "$W/server.log" 2>&1 &
SPID=$!
trap 'kill $SPID 2>/dev/null || true' EXIT
for _ in $(seq 300); do curl -fsS "http://127.0.0.1:$HTTP/health" >/dev/null 2>&1 && break; sleep 0.2; done

C=(curl -fsS --cacert "$W/root/root.crt" --resolve "ca.lan:$HTTPS:127.0.0.1")
code() { curl -s -o "$W/last.json" -w '%{http_code}' --cacert "$W/root/root.crt" --resolve "ca.lan:$HTTPS:127.0.0.1" "$@"; }
U="https://ca.lan:$HTTPS"
"${C[@]}" "$U/health" >/dev/null && ok "HTTPS works with the root as the only trust anchor" || fail "HTTPS works with the root as the only trust anchor"
[ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$HTTP/certs")" = 308 ] && ok "HTTP redirects to HTTPS" || fail "HTTP redirects to HTTPS"
curl -fsS "http://127.0.0.1:$HTTP/ca/root.der" | cmp - <(openssl x509 -in "$W/root/root.crt" -outform DER) && ok "root served over HTTP" || fail "root served over HTTP"

# 2. API issuance
AUTH=(-H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json')
"${C[@]}" "${AUTH[@]}" -d '{"common_name":"wiki.lan","sans":["10.0.0.5","wiki.internal"],"days":90}' "$U/api/v1/certificates" > "$W/issue.json"
jq -r .fullchain_pem "$W/issue.json" > "$W/leaf.fullchain.pem"
jq -r .certificate_pem "$W/issue.json" > "$W/leaf.pem"
jq -r .private_key "$W/issue.json" > "$W/leaf.key"
SERIAL=$(jq -r .certificate.serial "$W/issue.json")
openssl verify -CAfile "$W/root/root.crt" -untrusted "$W/intermediate.crt" -purpose sslserver "$W/leaf.pem" >/dev/null && ok "API certificate verifies (sslserver purpose)" || fail "API certificate verifies (sslserver purpose)"
openssl x509 -in "$W/leaf.pem" -noout -ext subjectAltName | contains 'IP Address:10.0.0.5' && ok "SANs include the IP" || fail "SANs include the IP"
openssl x509 -in "$W/leaf.pem" -noout -text | contains "CA Issuers - URI:http://ca.lan:$HTTP/ca/intermediate.der" && ok "AIA extension present" || fail "AIA extension present"
[ "$(openssl pkey -in "$W/leaf.key" -pubout | openssl sha256)" = "$(openssl x509 -in "$W/leaf.pem" -pubkey -noout | openssl sha256)" ] && ok "private key matches" || fail "private key matches"

openssl s_server -accept 127.0.0.1:18444 -cert "$W/leaf.pem" -cert_chain "$W/intermediate.crt" -key "$W/leaf.key" -www -quiet >/dev/null 2>&1 &
OPID=$!
sleep 0.5
curl -fsS --cacert "$W/root/root.crt" --resolve wiki.lan:18444:127.0.0.1 https://wiki.lan:18444/ >/dev/null && ok "TLS server with the issued fullchain is trusted by curl" || fail "TLS server with the issued fullchain is trusted by curl"
kill $OPID

# 3. CSR flow and code signing
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$W/app.key" -subj "/CN=app.lan" \
  -addext "subjectAltName=DNS:app.lan,DNS:www.app.lan" -out "$W/app.csr" 2>/dev/null
jq -n --rawfile csr "$W/app.csr" '{profile:"tls-server", csr:$csr}' | "${C[@]}" "${AUTH[@]}" -d @- "$U/api/v1/certificates" > "$W/csr.json"
[ "$(jq -r '.certificate.sans|join(",")' "$W/csr.json")" = "app.lan,www.app.lan" ] && [ "$(jq -r '.private_key // "none"' "$W/csr.json")" = none ] \
  && ok "CSR signed, SANs taken from the CSR, no key returned" || fail "CSR signed, SANs taken from the CSR, no key returned"
"${C[@]}" "${AUTH[@]}" -d '{"profile":"code-signing","common_name":"Homelab Code Signing","organization":"Homelab"}' "$U/api/v1/certificates" > "$W/cs.json"
CS=$(jq -r .certificate.serial "$W/cs.json")
jq -r .certificate_pem "$W/cs.json" | openssl x509 -noout -ext extendedKeyUsage | contains 'Code Signing' && ok "code-signing EKU" || fail "code-signing EKU"
"${C[@]}" "${AUTH[@]}" -d '{"password":"pfxpass"}' "$U/api/v1/certificates/$CS/pfx" -o "$W/cs.pfx"
[ "$(openssl pkcs12 -in "$W/cs.pfx" -passin pass:pfxpass -nokeys 2>/dev/null | grep -c 'BEGIN CERTIFICATE')" = 3 ] && ok "PFX opens with openssl and holds 3 certificates" || fail "PFX opens with openssl and holds 3 certificates"

# 4. revoke → CRL
[ "$(code "${AUTH[@]}" -d '{"reason":"superseded","compromised_at":"2d"}' "$U/api/v1/certificates/$SERIAL/revoke")" = 400 ] \
  && ok "revoke: a compromise time needs key-compromise" || fail "revoke: compromise time with another reason"
[ "$(code "${AUTH[@]}" -d '{"reason":"key-compromise","compromised_at":"2999-01-01"}' "$U/api/v1/certificates/$SERIAL/revoke")" = 400 ] \
  && ok "revoke: a compromise time in the future is refused" || fail "revoke: future compromise time"
"${C[@]}" "${AUTH[@]}" -X POST -d '{"reason":"key-compromise","compromised_at":"2026-01-02T03:04:05Z"}' "$U/api/v1/certificates/$SERIAL/revoke"
curl -fsS "http://127.0.0.1:$HTTP/crl/intermediate.crl" -o "$W/int.crl"
{ openssl crl -inform DER -in "$W/int.crl" -CAfile "$W/intermediate.crt" -noout 2>&1 || true; } | contains 'verify OK' && ok "CRL signature verifies" || fail "CRL signature verifies"
openssl crl -inform DER -in "$W/int.crl" -out "$W/int.crl.pem"
cat "$W/root/root.crt" "$W/intermediate.crt" "$W/int.crl.pem" > "$W/crlchain.pem"
{ openssl verify -crl_check -CAfile "$W/crlchain.pem" "$W/leaf.pem" 2>&1 || true; } | contains 'certificate revoked' && ok "openssl -crl_check reports the certificate as revoked" || fail "openssl -crl_check reports the certificate as revoked"
openssl crl -inform DER -in "$W/int.crl" -noout -text > "$W/int.crl.txt"
contains 'Issuing Distribution Point: critical' < "$W/int.crl.txt" && contains 'Only User Certificates' < "$W/int.crl.txt" \
  && grep -Eq 'URI:http://[^ ]+/crl/intermediate.crl' "$W/int.crl.txt" \
  && ok "CRL: issuing distribution point with the CRL URL, user certificates only" || fail "CRL: issuing distribution point"
grep -A1 'Invalidity Date' "$W/int.crl.txt" | contains 'Jan  2 03:04:05 2026 GMT' && ok "CRL: invalidity date from compromised_at" || fail "CRL: invalidity date"
jq -r .certificate_pem "$W/cs.json" > "$W/cs.pem"
{ openssl verify -crl_check -purpose any -CAfile "$W/crlchain.pem" "$W/cs.pem" 2>&1 || true; } | contains ': OK' \
  && ok "openssl -crl_check accepts a valid certificate against the CRL's distribution point" || fail "openssl -crl_check on a valid certificate"

# 4b. Prometheus metrics
[ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$MET/metrics")" = 401 ] && ok "metrics without the bearer token: 401" || fail "metrics without the bearer token: 401"
[ "$(curl -s -o /dev/null -w '%{http_code}' -H 'Authorization: Bearer wrong' "http://127.0.0.1:$MET/metrics")" = 401 ] && ok "metrics with a wrong token: 401" || fail "metrics with a wrong token: 401"
curl -fsS -H "Authorization: Bearer $(cat "$W/metrics-token")" "http://127.0.0.1:$MET/metrics" > "$W/metrics.txt" && ok "metrics with the token: 200" || fail "metrics with the token: 200"
contains 'notario_build_info{version="[0-9.]*",key_backend="file"} 1' < "$W/metrics.txt" && ok "metrics: build info shows the file key backend" || fail "metrics: build info"
awk '/^notario_certificates_issued_total\{kind="issue",profile="tls-server",source="api"\}/ {found=$2>=1} END {exit !found}' "$W/metrics.txt" && ok "metrics: API issuance counted" || fail "metrics: API issuance counted"
contains '^notario_audit_events_total{action="cert.revoke",outcome="ok"} 1$' < "$W/metrics.txt" && ok "metrics: revocation counted from the audit log" || fail "metrics: revocation counted"
awk -v now="$(date +%s)" '/^notario_crl_next_update_timestamp_seconds / {ok=$2>now} END {exit !ok}' "$W/metrics.txt" && ok "metrics: CRL nextUpdate is in the future" || fail "metrics: CRL nextUpdate"
awk '/^notario_signing_duration_seconds_count\{op="leaf"\}/ {ok=$2>0} END {exit !ok}' "$W/metrics.txt" && ok "metrics: signing latency histogram" || fail "metrics: signing latency histogram"
contains '^notario_certificates{state="revoked"} 1$' < "$W/metrics.txt" && contains '^notario_ca_not_after_timestamp_seconds{ca="intermediate"} [0-9]' < "$W/metrics.txt" \
  && ok "metrics: certificate and CA gauges" || fail "metrics: certificate and CA gauges"
contains '^notario_http_requests_total{area="api",code="2xx"} [0-9]' < "$W/metrics.txt" && ok "metrics: HTTP requests by area" || fail "metrics: HTTP requests by area"
{ "${C[@]}" -L "$U/metrics" 2>/dev/null || true; } | contains notario_build_info && fail "metrics leaked on the HTTPS listener" || ok "metrics are not served on the HTTPS listener"

# 5. CLI
export HOME="$W/home" XDG_CONFIG_HOME="$W/home/.config"
FP=$(openssl x509 -in "$W/root/root.crt" -noout -fingerprint -sha256 | cut -d= -f2)
"$NOTARIO" login --server "https://127.0.0.1:$HTTPS" --token "$TOKEN" --fingerprint "$FP" >/dev/null && ok "notario login (fingerprint pinned)" || fail "notario login (fingerprint pinned)"
"$NOTARIO" issue nas.lan --san 10.0.0.20 --out "$W/out" >/dev/null
[ -f "$W/out/nas.lan.key" ] && [ "$(stat -c %a "$W/out/nas.lan.key")" = 600 ] && ok "notario issue writes the key with mode 600" || fail "notario issue writes the key with mode 600"
"$NOTARIO" list --status revoked | contains wiki.lan && ok "notario list --status revoked" || fail "notario list --status revoked"
NAS=$("$NOTARIO" list -q nas.lan --json | jq -r '.[0].serial')
"$NOTARIO" renew "$NAS" --out "$W/out/renew" >/dev/null && [ -f "$W/out/renew/nas.lan.key" ] && ok "notario renew" || fail "notario renew"
if "$NOTARIO" login --server "https://127.0.0.1:$HTTPS" --token "$TOKEN" --fingerprint "00:11" >/dev/null 2>&1; then fail "login accepted a wrong fingerprint"; else ok "notario login rejects a wrong fingerprint"; fi

# 6. web UI
CJ="$W/cookies"
"${C[@]}" -c "$CJ" -o /dev/null -d "username=admin&password=e2e-password-123&next=/" "$U/login"
"${C[@]}" -b "$CJ" "$U/" | contains 'Expiring within 30 days' && ok "web login + dashboard" || fail "web login + dashboard"
"${C[@]}" -b "$CJ" "$U/certs/$NAS" | contains 'nas.lan' && ok "certificate page" || fail "certificate page"
CSRF=$("${C[@]}" -b "$CJ" "$U/certs/new" | grep -o 'name="csrf" value="[^"]*"' | head -1 | cut -d'"' -f4)
LOC=$("${C[@]}" -b "$CJ" -o /dev/null -w '%{redirect_url}' --data-urlencode "csrf=$CSRF" -d "profile=tls-server&mode=generate&common_name=web.lan&sans=10.1.1.1&days=30" "$U/certs/new")
echo "$LOC" | contains '/certs/.*issued=1' && ok "issue via the web form" || fail "issue via the web form"
CODE=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$W/root/root.crt" --resolve "ca.lan:$HTTPS:127.0.0.1" -b "$CJ" -d "csrf=wrong&profile=tls-server&mode=generate&common_name=x.lan" "$U/certs/new")
[ "$CODE" = 400 ] && ok "web form rejects a bad CSRF token" || fail "web form rejects a bad CSRF token"
for p in /certs /certs/new /tokens /acme-admin /audit /endpoints /settings /install /docs/overview; do
  [ "$(curl -s -o /dev/null -w '%{http_code}' --cacert "$W/root/root.crt" --resolve "ca.lan:$HTTPS:127.0.0.1" -b "$CJ" "$U$p")" = 200 ] || fail "page $p"
done
ok "all web pages render"
[ "$(curl -s -o /dev/null -w '%{http_code}' --cacert "$W/root/root.crt" --resolve "ca.lan:$HTTPS:127.0.0.1" "$U/api/v1/certificates")" = 401 ] && ok "API without a token is 401" || fail "API without a token is 401"

# 6b. audit log
curl -s -o /dev/null --cacert "$W/root/root.crt" --resolve "ca.lan:$HTTPS:127.0.0.1" -d "username=admin&password=wrong&next=/" "$U/login"
"${C[@]}" "${AUTH[@]}" "$U/api/v1/audit?limit=1000" > "$W/audit.json"
jq -e --arg s "$SERIAL" 'any(.[]; .action=="cert.issue" and .target==$s and .actor=="token:e2e" and .client_ip=="127.0.0.1")' "$W/audit.json" >/dev/null \
  && ok "audit: API issuance recorded with token and client IP" || fail "audit: API issuance"
jq -e --arg s "$SERIAL" 'any(.[]; .action=="cert.revoke" and .target==$s and .detail.reason=="key-compromise" and .detail.compromised_at=="2026-01-02 03:04 UTC")' "$W/audit.json" >/dev/null \
  && ok "audit: revocation recorded with reason" || fail "audit: revocation"
jq -e --arg s "$CS" 'any(.[]; .action=="pfx.download" and .target==$s)' "$W/audit.json" >/dev/null && ok "audit: PFX download recorded" || fail "audit: PFX download"
jq -e 'any(.[]; .action=="cert.renew" and .detail.renewed_from != null)' "$W/audit.json" >/dev/null && ok "audit: renewal recorded" || fail "audit: renewal"
jq -e 'any(.[]; .action=="auth.login" and .outcome=="ok" and .actor=="web:admin") and any(.[]; .action=="auth.login" and .outcome=="failed")' "$W/audit.json" >/dev/null \
  && ok "audit: web logins (ok and failed)" || fail "audit: web logins"
jq -e 'any(.[]; .action=="token.create" and .actor=="cli" and .target=="e2e")' "$W/audit.json" >/dev/null && ok "audit: CLI token creation" || fail "audit: CLI token creation"
[ "$("${C[@]}" "${AUTH[@]}" "$U/api/v1/audit?action=cert.revoke" | jq 'map(.action) | unique | join(",")' -r)" = cert.revoke ] && ok "audit: action filter" || fail "audit: action filter"
"${C[@]}" -b "$CJ" "$U/certs/$SERIAL" | contains 'cert.revoke' && ok "audit: history on the certificate page" || fail "audit: certificate history"
"${C[@]}" -b "$CJ" "$U/audit?action=auth." | contains 'audit-bad' && ok "audit: web page highlights failures" || fail "audit: web page"
NOTARIO_AUDIT=$("$NOTARIO" audit --action cert.issue --since 1h) && echo "$NOTARIO_AUDIT" | contains 'nas.lan' && ok "notario audit" || fail "notario audit"

# 6c. scoped API tokens
K8S=$("$SRV" --data-dir "$D" token k8s --scope read,issue --names '*.k8s.lan' --profile tls-server --max-days 90 --expires 1d 2>/dev/null)
KA=(-H "Authorization: Bearer $K8S" -H 'Content-Type: application/json')
[ "$(code "${KA[@]}" -d '{"common_name":"a.k8s.lan"}' "$U/api/v1/certificates")" = 201 ] && ok "scoped token issues inside its names" || fail "scoped token issues inside its names: $(cat "$W/last.json")"
K8SSERIAL=$(jq -r .certificate.serial "$W/last.json")
[ "$(jq -r .certificate.days_left "$W/last.json")" -le 90 ] && ok "scoped token: max_days caps the default validity" || fail "scoped token: max_days"
[ "$(code "${KA[@]}" -d '{"common_name":"nas.lan"}' "$U/api/v1/certificates")" = 403 ] && ok "scoped token: other name → 403" || fail "scoped token: other name"
[ "$(code "${KA[@]}" -d '{"common_name":"b.k8s.lan","sans":["nas.lan"]}' "$U/api/v1/certificates")" = 403 ] && ok "scoped token: one bad SAN → 403" || fail "scoped token: one bad SAN"
jq -n --rawfile csr "$W/app.csr" '{csr:$csr}' > "$W/csr-req.json"
[ "$(code "${KA[@]}" -d @"$W/csr-req.json" "$U/api/v1/certificates")" = 403 ] && ok "scoped token: CSR with a disallowed SAN → 403" || fail "scoped token: CSR SAN"
[ "$(code "${KA[@]}" -d '{"common_name":"a.k8s.lan","days":365}' "$U/api/v1/certificates")" = 403 ] && ok "scoped token: days > max_days → 403" || fail "scoped token: explicit days"
[ "$(code "${KA[@]}" -d '{"profile":"tls-client","common_name":"x.k8s.lan"}' "$U/api/v1/certificates")" = 403 ] && ok "scoped token: other profile → 403" || fail "scoped token: profile"
[ "$(code "${KA[@]}" "$U/api/v1/certificates/$K8SSERIAL/key.pem")" = 403 ] && ok "scoped token: key.pem without keys scope → 403" || fail "scoped token: key.pem"
[ "$(code "${KA[@]}" -d {} "$U/api/v1/certificates/$K8SSERIAL/revoke")" = 403 ] && ok "scoped token: revoke without scope → 403" || fail "scoped token: revoke"
[ "$(code "${KA[@]}" "$U/api/v1/certificates/$NAS")" = 404 ] && ok "scoped token: certificates outside its names look absent" || fail "scoped token: visibility"
[ "$(code "${KA[@]}" "$U/api/v1/certificates")" = 200 ] && [ "$(jq -r '[.[].common_name] | unique | join(",")' "$W/last.json")" = a.k8s.lan ] \
  && ok "scoped token: list only shows its own names" || fail "scoped token: list filter: $(jq -c '[.[].common_name]' "$W/last.json")"
[ "$(code "${KA[@]}" -X POST -d '{}' "$U/api/v1/certificates/$K8SSERIAL/renew")" = 201 ] && [ "$(jq -r '.private_key // "none"' "$W/last.json")" = none ] \
  && ok "scoped token: renew works but withholds the stored key" || fail "scoped token: renew"
[ "$(code "${KA[@]}" "$U/api/v1/audit")" = 403 ] && ok "scoped token: audit without scope → 403" || fail "scoped token: audit"
[ "$(code "${KA[@]}" "$U/api/v1/token")" = 200 ] && [ "$(jq -r '.scopes|join(",")' "$W/last.json")" = issue,read ] && ok "whoami reports the token's scopes" || fail "whoami"
"${C[@]}" "${AUTH[@]}" "$U/api/v1/audit?action=token.denied&limit=100" | jq -e 'length >= 8 and all(.[]; .actor=="token:k8s" and .outcome=="denied")' >/dev/null \
  && ok "audit: refused token requests are recorded" || fail "audit: token.denied"
OLD=$("$SRV" --data-dir "$D" token old --expires 2000-01-01 2>/dev/null)
[ "$(code -H "Authorization: Bearer $OLD" "$U/api/v1/ca")" = 401 ] && grep -q expired "$W/last.json" && ok "expired token → 401" || fail "expired token"
CSRF=$("${C[@]}" -b "$CJ" "$U/tokens" | grep -o 'name="csrf" value="[^"]*"' | head -1 | cut -d'"' -f4)
"${C[@]}" -b "$CJ" --data-urlencode "csrf=$CSRF" -d 'name=web-ro&scope=read&scope=revoke&names=*.web.lan&expires=30d' "$U/tokens" > "$W/tokens.html"
grep -q 'read, revoke · names: \*.web.lan' "$W/tokens.html" && ok "web: create a scoped token" || fail "web: create a scoped token"
"${C[@]}" -b "$CJ" --data-urlencode "csrf=$CSRF" -d 'name=bad&scope=read&names=a.*.lan' "$U/tokens" | contains "only allowed as a leading" && ok "web: invalid name pattern is refused" || fail "web: invalid pattern"

# 6d. TLS endpoint scanner
"${C[@]}" "${AUTH[@]}" -d '{"common_name":"scan.lan","sans":["127.0.0.1"],"days":200}' "$U/api/v1/certificates" > "$W/scan.json"
jq -r .certificate_pem "$W/scan.json" > "$W/scan.pem"; jq -r .private_key "$W/scan.json" > "$W/scan.key"
SCANSERIAL=$(jq -r .certificate.serial "$W/scan.json")
SP=18445
serve_tls() { openssl s_server -accept 127.0.0.1:$SP "$@" -www -quiet >/dev/null 2>&1 & TPID=$!; sleep 0.5; }
serve_tls -cert "$W/scan.pem" -cert_chain "$W/intermediate.crt" -key "$W/scan.key"
CSRF=$("${C[@]}" -b "$CJ" "$U/endpoints" | grep -o 'name="csrf" value="[^"]*"' | head -1 | cut -d'"' -f4)
"${C[@]}" -b "$CJ" -o /dev/null --data-urlencode "csrf=$CSRF" -d "host=127.0.0.1&port=$SP" "$U/endpoints"
ep() { "${C[@]}" "${AUTH[@]}" "$U/api/v1/endpoints" | jq -c --arg e "127.0.0.1:$SP" '.[] | select(.endpoint==$e)'; }
rescan() { "${C[@]}" -b "$CJ" -o /dev/null --data-urlencode "csrf=$CSRF" -X POST "$U/endpoints/$EPID/scan"; }
EPID=$(ep | jq -r .id)
[ "$(ep | jq -r '[.status, .chain_complete, .serial] | join(" ")')" = "ok true $SCANSERIAL" ] && ok "scanner: endpoint serving the current certificate is ok" || fail "scanner: ok ($(ep))"
"${C[@]}" -b "$CJ" "$U/certs/$SCANSERIAL" | contains "127.0.0.1:$SP" && ok "scanner: certificate page lists where it is served" || fail "scanner: seen on"
"${C[@]}" "${AUTH[@]}" -X POST -d '{}' "$U/api/v1/certificates/$SCANSERIAL/renew" > "$W/scan2.json"
SCAN2=$(jq -r .certificate.serial "$W/scan2.json")
rescan
[ "$(ep | jq -r .status)" = outdated ] && ep | jq -r .detail | contains "$SCAN2" && ok "scanner: renewed but not deployed → outdated" || fail "scanner: outdated ($(ep))"
"${C[@]}" -b "$CJ" "$U/" | contains 'Endpoints needing attention' && ok "scanner: dashboard lists endpoints needing attention" || fail "scanner: dashboard"
"$NOTARIO" endpoints --problems | contains "127.0.0.1:$SP.*outdated" && ok "notario endpoints --problems" || fail "notario endpoints --problems"
kill $TPID; wait $TPID 2>/dev/null || true
jq -r .certificate_pem "$W/scan2.json" > "$W/scan2.pem"
serve_tls -cert "$W/scan2.pem" -key "$W/scan.key"
rescan
[ "$(ep | jq -r '[.status, .chain_complete, .needs_attention] | join(" ")')" = "ok false true" ] && ok "scanner: leaf without intermediate is flagged" || fail "scanner: incomplete chain ($(ep))"
kill $TPID; wait $TPID 2>/dev/null || true
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$W/self.key" -out "$W/self.pem" -subj /CN=proxmox -days 30 -addext subjectAltName=IP:127.0.0.1 2>/dev/null
serve_tls -cert "$W/self.pem" -key "$W/self.key"
rescan
[ "$(ep | jq -r .status)" = foreign ] && ok "scanner: self-signed certificate → foreign" || fail "scanner: foreign ($(ep))"
kill $TPID; wait $TPID 2>/dev/null || true
rescan
[ "$(ep | jq -r .status)" = unreachable ] && ok "scanner: closed port → unreachable" || fail "scanner: unreachable ($(ep))"
"${C[@]}" "${AUTH[@]}" "$U/api/v1/audit?action=endpoint.status&target=127.0.0.1:$SP" | jq -e '[.[].detail.to] | index("outdated") and index("foreign") and index("unreachable")' >/dev/null \
  && ok "scanner: status changes are in the audit log" || fail "scanner: audit"
"${C[@]}" -b "$CJ" -o /dev/null --data-urlencode "csrf=$CSRF" "$U/endpoints/scan"
for _ in $(seq 60); do
  "${C[@]}" "${AUTH[@]}" "$U/api/v1/endpoints" > "$W/eps.json"
  jq -e 'any(.[]; .host=="nas.lan" and .source=="auto") and all(.[]; .last_scan != null)' "$W/eps.json" >/dev/null && break; sleep 0.5
done
jq -e 'any(.[]; .host=="nas.lan" and .source=="auto" and .port==443) and all(.[]; .host != "wiki.lan") and all(.[]; .last_scan != null)' "$W/eps.json" >/dev/null \
  && ok "scanner: full scan adds SANs of active certificates (not revoked ones)" || fail "scanner: auto targets $(jq -c '[.[] | [.endpoint, .source, .status]]' "$W/eps.json")"
[ "$(code "${KA[@]}" "$U/api/v1/endpoints")" = 200 ] && jq -e 'all(.[]; .host | endswith(".k8s.lan"))' "$W/last.json" >/dev/null \
  && ok "scanner: constrained tokens only see their own hosts" || fail "scanner: token filter"

# 6d2. post-quantum key exchange (needs OpenSSL >= 3.5 for ML-KEM)
if openssl list -kem-algorithms 2>/dev/null | grep -qi mlkem768; then
  # -brief prints "Negotiated TLS1.3 group: X" for hybrid groups and "Peer Temp Key: X, N bits" otherwise.
  tlsgroup() { echo | openssl s_client -connect "127.0.0.1:$HTTPS" -servername ca.lan -brief "$@" 2>&1 | grep -iE 'group|temp key' || true; }
  tlsgroup -groups X25519MLKEM768 | contains 'X25519MLKEM768' \
    && ok "HTTPS listener negotiates the hybrid post-quantum group X25519MLKEM768" || fail "PQ key exchange: $(tlsgroup -groups X25519MLKEM768)"
  tlsgroup -groups X25519 | contains 'Temp Key: X25519,' && tlsgroup -groups P-256 -tls1_2 | contains -E 'prime256v1|P-256' \
    && ok "HTTPS listener still serves classical-only clients (X25519; TLS 1.2 with P-256, the curve TLS 1.2 also needs for the P-256 certificate)" \
    || fail "classical key exchange: $(tlsgroup -groups X25519) / $(tlsgroup -groups P-256 -tls1_2)"
  serve_tls -cert "$W/scan2.pem" -cert_chain "$W/intermediate.crt" -key "$W/scan.key" -groups X25519MLKEM768:X25519
  rescan
  [ "$(ep | jq -r '[.tls_version, .kx_group, .post_quantum] | join(" ")')" = "TLS 1.3 X25519MLKEM768 true" ] \
    && "${C[@]}" -b "$CJ" "$U/endpoints" | contains '>post-quantum<' \
    && ok "scanner: records a hybrid post-quantum key exchange (API and Endpoints page)" || fail "scanner: PQ group ($(ep))"
  kill $TPID; wait $TPID 2>/dev/null || true
  serve_tls -cert "$W/scan2.pem" -cert_chain "$W/intermediate.crt" -key "$W/scan.key" -groups secp384r1
  rescan
  [ "$(ep | jq -r '[.kx_group, .post_quantum] | join(" ")')" = "secp384r1 false" ] \
    && ok "scanner: records a classical-only key exchange" || fail "scanner: classical group ($(ep))"
  kill $TPID; wait $TPID 2>/dev/null || true
  rescan   # back to unreachable, as the checks above left it
else
  echo "SKIP post-quantum checks (OpenSSL without ML-KEM)"
fi

# 6e. users, teams and roles
"$SRV" --data-dir "$D" team create payments --names '*.payments.lan' --profile tls-server --max-days 90 >/dev/null
echo "alice-password-123" | "$SRV" --data-dir "$D" user add alice --password-stdin >/dev/null
echo "bob-password-1234" | "$SRV" --data-dir "$D" user add bob --password-stdin >/dev/null
"$SRV" --data-dir "$D" team add-member payments alice --role operator >/dev/null
"$SRV" --data-dir "$D" team add-member payments bob --role viewer >/dev/null
"$SRV" --data-dir "$D" user list | contains '^alice .*payments:operator' && ok "CLI: users, teams and roles" || fail "CLI: users and teams"
CA="$W/alice.cookies" CB="$W/bob.cookies"
"${C[@]}" -c "$CA" -o /dev/null -d "username=alice&password=alice-password-123&next=/" "$U/login"
"${C[@]}" -c "$CB" -o /dev/null -d "username=bob&password=bob-password-1234&next=/" "$U/login"
ACSRF=$("${C[@]}" -b "$CA" "$U/certs/new" | grep -o 'name="csrf" value="[^"]*"' | head -1 | cut -d'"' -f4)
LOC=$("${C[@]}" -b "$CA" -o /dev/null -w '%{redirect_url}' --data-urlencode "csrf=$ACSRF" -d "profile=tls-server&mode=generate&common_name=a.payments.lan" "$U/certs/new")
PAY=$(echo "$LOC" | sed -n 's#.*/certs/\([0-9a-f]*\)?issued=1#\1#p')
[ -n "$PAY" ] && ok "team operator issues inside the team's names" || fail "team operator issue: $LOC"
"${C[@]}" "${AUTH[@]}" "$U/api/v1/certificates/$PAY" | jq -e '.days_left <= 90' >/dev/null && ok "team max_days caps the default validity" || fail "team max_days"
[ "$(code -b "$CA" --data-urlencode "csrf=$ACSRF" -d "profile=tls-server&mode=generate&common_name=nas2.lan" "$U/certs/new")" = 403 ] && ok "team operator: name outside the team → 403" || fail "team operator: outside name"
[ "$(code -b "$CA" --data-urlencode "csrf=$ACSRF" -d "profile=tls-client&mode=generate&common_name=x.payments.lan" "$U/certs/new")" = 403 ] && ok "team operator: profile outside the team → 403" || fail "team operator: profile"
code -b "$CA" "$U/certs" >/dev/null; grep -q 'a.payments.lan' "$W/last.json" && ! grep -q 'nas.lan' "$W/last.json" && ok "team member: certificate list only shows the team's certificates" || fail "team member: list filter"
[ "$(code -b "$CA" "$U/certs/$NAS")" = 404 ] && ok "team member: other certificates look absent (404)" || fail "team member: visibility"
for p in /tokens /admin/users /acme-admin; do [ "$(code -b "$CA" "$U$p")" = 403 ] || fail "team member: $p should be 403"; done
ok "team member: admin pages → 403"
[ "$(code -b "$CB" "$U/audit")" = 403 ] && ok "team viewer: audit log → 403" || fail "team viewer: audit"
for p in / /certs /teams /settings /endpoints /audit "/certs/$PAY"; do [ "$(code -b "$CA" "$U$p")" = 200 ] || fail "team member: page $p"; done
ok "team member: own pages render"
BCSRF=$("${C[@]}" -b "$CB" "$U/settings" | grep -o 'name="csrf" value="[^"]*"' | head -1 | cut -d'"' -f4)
[ "$(code -b "$CB" "$U/certs/$PAY")" = 200 ] && ! grep -q '/revoke' "$W/last.json" && ok "team viewer sees the certificate without revoke controls" || fail "team viewer: page"
[ "$(code -b "$CB" --data-urlencode "csrf=$BCSRF" -d reason=superseded "$U/certs/$PAY/revoke")" = 403 ] && ok "team viewer: revoke → 403" || fail "team viewer: revoke"
[ "$(code -b "$CB" "$U/certs/$PAY/key.pem")" = 403 ] && ok "team viewer: key download → 403" || fail "team viewer: key.pem"
[ "$(code -b "$CA" "$U/certs/$PAY/key.pem")" = 403 ] && ok "team operator: stored key download → 403 (team admins only)" || fail "team operator: key.pem"
[ "$(code -b "$CB" "$U/certs/new")" = 403 ] && ok "team viewer: issue form → 403" || fail "team viewer: issue form"
"${C[@]}" "${AUTH[@]}" "$U/api/v1/audit?action=access.denied&limit=100" | jq -e 'any(.[]; .actor=="web:bob") and any(.[]; .actor=="web:alice")' >/dev/null \
  && ok "audit: refused web requests are recorded (access.denied)" || fail "audit: access.denied"
for p in /teams /teams/1 /admin/users "/certs?owner=none" "/certs?owner=1"; do [ "$(code -b "$CJ" "$U$p")" = 200 ] || fail "admin: page $p"; done
"${C[@]}" -b "$CJ" "$U/certs?owner=1" | contains 'a.payments.lan' && ! "${C[@]}" -b "$CJ" "$U/certs?owner=none" | contains 'a.payments.lan' && ok "admin: owner filter (team / unowned)" || fail "admin: owner filter"
"$SRV" --data-dir "$D" team update payments --names '*.other.lan' >/dev/null
[ "$(code -b "$CA" "$U/certs/$PAY")" = 404 ] && ok "narrowing a team applies at once" || fail "team narrowing"
"$SRV" --data-dir "$D" team update payments --names '*.payments.lan' >/dev/null
"$SRV" --data-dir "$D" user disable alice >/dev/null
[ "$(code -b "$CA" "$U/")" = 303 ] && ok "disabling a user ends their session" || fail "user disable: session"
[ "$(code -d "username=alice&password=alice-password-123&next=/" "$U/login")" = 401 ] && ok "disabled user cannot log in" || fail "user disable: login"
if "$SRV" --data-dir "$D" user set-admin admin --off >/dev/null 2>&1; then fail "the last admin was demoted"; else ok "the last admin cannot be demoted"; fi
for _ in $(seq 10); do code -d "username=mallory&password=x&next=/" "$U/login" >/dev/null; done
[ "$(code -d "username=mallory&password=x&next=/" "$U/login")" = 429 ] && ok "login rate limiting per user (429)" || fail "login rate limiting"

# 6f. team tokens, team admins, team audit
CI=$("$SRV" --data-dir "$D" token ci --team payments --scope read,issue,audit --names '*.ci.payments.lan' 2>/dev/null) && ok "CLI: team token inside the team's names" || fail "CLI: team token"
if "$SRV" --data-dir "$D" token wide --team payments --names '*.lan' >/dev/null 2>&1; then fail "a team token wider than its team was created"; else ok "CLI: team token wider than the team is refused"; fi
TA=(-H "Authorization: Bearer $CI" -H 'Content-Type: application/json')
[ "$(code "${TA[@]}" "$U/api/v1/token")" = 200 ] && [ "$(jq -r '.team + " " + .name' "$W/last.json")" = "payments payments/ci" ] && ok "whoami shows the token's team" || fail "whoami team: $(cat "$W/last.json")"
[ "$(code "${TA[@]}" -d '{"common_name":"x.ci.payments.lan"}' "$U/api/v1/certificates")" = 201 ] && ok "team token issues inside its names" || fail "team token issue: $(cat "$W/last.json")"
CISERIAL=$(jq -r .certificate.serial "$W/last.json")
[ "$(code "${TA[@]}" -d '{"common_name":"y.payments.lan"}' "$U/api/v1/certificates")" = 403 ] && ok "team token: a team name outside the token's own names → 403" || fail "team token: own names"
"${C[@]}" "${AUTH[@]}" "$U/api/v1/audit?action=cert.issue&target=$CISERIAL" | jq -e '.[0].actor == "token:payments/ci"' >/dev/null && ok "audit: a team token acts as token:<team>/<name>" || fail "audit: team token actor"
[ "$(code "${TA[@]}" "$U/api/v1/audit?limit=1000")" = 200 ] && jq -e --arg c "$CISERIAL" --arg p "$PAY" --arg n "$NAS" 'any(.[]; .target==$c) and all(.[]; .target != $p and .target != $n and .actor != "token:e2e")' "$W/last.json" >/dev/null \
  && ok "team token: audit log limited to what the token can see" || fail "team token: audit scope"
"$SRV" --data-dir "$D" team update payments --names '*.other.lan' >/dev/null
[ "$(code "${TA[@]}" -d '{"common_name":"z.ci.payments.lan"}' "$U/api/v1/certificates")" = 403 ] && ok "narrowing a team narrows its existing tokens" || fail "team narrowing: tokens"
"$SRV" --data-dir "$D" team update payments --names '*.payments.lan' >/dev/null
"$SRV" --data-dir "$D" user enable alice >/dev/null
"$SRV" --data-dir "$D" team add-member payments alice --role admin >/dev/null
"${C[@]}" -c "$CA" -o /dev/null -d "username=alice&password=alice-password-123&next=/" "$U/login"
[ "$(code -b "$CA" "$U/tokens")" = 200 ] && grep -q 'ci<div' "$W/last.json" && ! grep -q 'e2e<div' "$W/last.json" && ok "team admin sees only the team's tokens" || fail "team admin: token list"
ACSRF=$("${C[@]}" -b "$CA" "$U/tokens" | grep -o 'name="csrf" value="[^"]*"' | head -1 | cut -d'"' -f4)
"${C[@]}" -b "$CA" --data-urlencode "csrf=$ACSRF" -d 'name=wide&team=1&scope=read&names=*.lan' "$U/tokens" | contains "outside the team" && ok "team admin: a token wider than the team is refused" || fail "team admin: wide token"
"${C[@]}" -b "$CA" --data-urlencode "csrf=$ACSRF" -d 'name=web-ci&team=1&scope=read&names=*.web.payments.lan' "$U/tokens" | contains 'New token "payments.*web-ci"' && ok "team admin creates a team token" || fail "team admin: team token"
"${C[@]}" -b "$CA" --data-urlencode "csrf=$ACSRF" -d 'name=global&scope=read' "$U/tokens" | contains 'choose a team' && ok "team admin cannot create global tokens" || fail "team admin: global token"
[ "$(code -b "$CA" "$U/acme-admin")" = 200 ] && ok "team admin: ACME page" || fail "team admin: ACME page"
[ "$(code -b "$CA" "$U/certs/$PAY/key.pem")" = 200 ] && ok "team admin downloads the team's stored keys" || fail "team admin: key.pem"
[ "$(code -b "$CA" "$U/audit")" = 200 ] && grep -q "$PAY" "$W/last.json" && ! grep -q "$NAS" "$W/last.json" && ok "team admin: audit page limited to the team" || fail "team admin: audit"

# 6g. expiry notifications: a webhook catcher and an SMTP sink on localhost
HOOKP=18091 SMTPP=18025
cat > "$W/hook.py" <<'PY'
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        with open(sys.argv[2], "ab") as f:
            f.write(body.replace(b"\n", b" ") + b"\n")
        self.send_response(200); self.end_headers()
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY
cat > "$W/smtp.py" <<'PY'
import socket, sys
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", int(sys.argv[1]))); srv.listen(5)
while True:
    c, _ = srv.accept(); f = c.makefile("rwb")
    def say(x): f.write(x.encode() + b"\r\n"); f.flush()
    # The readiness probe connects and drops at once: a reset must not kill the sink.
    try:
        say("220 sink")
        while True:
            line = f.readline()
            if not line: break
            cmd = line.decode(errors="replace").strip().upper()
            if cmd.startswith(("EHLO", "HELO")): say("250-sink\r\n250 8BITMIME")
            elif cmd == "DATA":
                say("354 go"); buf = []
                while (l := f.readline()) not in (b".\r\n", b""): buf.append(l)
                with open(sys.argv[2], "ab") as o: o.write(b"".join(buf) + b"=====END=====\n")
                say("250 queued")
            elif cmd == "QUIT": say("221 bye"); break
            else: say("250 ok")
    except OSError:
        pass
    c.close()
PY
python3 -I "$W/hook.py" $HOOKP "$W/hooks.txt" & HPID=$!
python3 -I "$W/smtp.py" $SMTPP "$W/mail.txt" & MPID=$!
trap 'kill $SPID $HPID $MPID 2>/dev/null || true' EXIT
# Wait until both sinks accept connections; a fixed sleep raced under load.
for port in $HOOKP $SMTPP; do
  for _ in $(seq 100); do (: < "/dev/tcp/127.0.0.1/$port") 2>/dev/null && break; sleep 0.1; done
done
sed -i 's/^webhook_allowed_hosts = \[/webhook_allowed_hosts = ["127.0.0.1", /' "$D/config.toml"
printf '\n[notify.smtp]\nhost = "127.0.0.1"\nport = %s\ntls = "none"\nfrom = "Notario <notario@ca.lan>"\n' $SMTPP >> "$D/config.toml"
# The running server reads config.toml only at start.
kill $SPID; wait $SPID 2>/dev/null || true
"$SRV" --data-dir "$D" serve >> "$W/server.log" 2>&1 &
SPID=$!
for _ in $(seq 300); do curl -fsS "http://127.0.0.1:$HTTP/health" >/dev/null 2>&1 && break; sleep 0.2; done
if "$SRV" --data-dir "$D" team notify payments --webhook http://10.0.0.1/x >/dev/null 2>&1; then fail "webhook to a host outside the allow-list accepted"; else ok "notify: webhook hosts are limited (SSRF guard)"; fi
"$SRV" --data-dir "$D" team notify payments --email ops@payments.lan --webhook "http://127.0.0.1:$HOOKP/hook" --kind json >/dev/null && ok "CLI: team notification settings" || fail "CLI: team notify"
"${C[@]}" "${AUTH[@]}" -d '{"common_name":"soon.payments.lan","days":5}' "$U/api/v1/certificates" >/dev/null
"$SRV" --data-dir "$D" notify run --dry-run | contains 'team payments: 1 certificate' && ok "notify run --dry-run" || fail "notify dry run"
[ ! -s "$W/hooks.txt" ] || fail "dry run sent something"
"$SRV" --data-dir "$D" notify run > "$W/notify1.txt" || { cat "$W/notify1.txt"; fail "notify run"; }
[ "$(wc -l < "$W/hooks.txt")" = 1 ] && jq -e '.event == "notario.digest" and .team == "payments" and (.certificates | length == 1) and .certificates[0].name == "soon.payments.lan" and .certificates[0].threshold == 7' "$W/hooks.txt" >/dev/null \
  && ok "notify: one webhook digest for the team's expiring certificate" || fail "notify webhook: $(cat "$W/hooks.txt")"
grep -Eq 'Subject: \[Notario\] 1 certificate expiring(, [0-9]+ endpoints? needs? attention)? \(team payments\)' "$W/mail.txt" && grep -q 'soon.payments.lan' "$W/mail.txt" && grep -q '^To: ops@payments.lan' "$W/mail.txt" \
  && ok "notify: one email to the team" || fail "notify email: $(head -c 600 "$W/mail.txt")"
"$SRV" --data-dir "$D" notify run | contains 'Nothing to send' && [ "$(wc -l < "$W/hooks.txt")" = 1 ] && ok "notify: a second run sends nothing" || fail "notify: dedupe"
"$SRV" --data-dir "$D" team notify payments --email ops@payments.lan --webhook "http://127.0.0.1:1/closed" >/dev/null
"${C[@]}" "${AUTH[@]}" -d '{"common_name":"soon2.payments.lan","days":3}' "$U/api/v1/certificates" >/dev/null
if "$SRV" --data-dir "$D" notify run > "$W/notify2.txt" 2>&1; then fail "a failed webhook was reported as sent"; fi
grep -q 'email.*sent' "$W/notify2.txt" && grep -q 'webhook.*FAILED' "$W/notify2.txt" && ok "notify: a failed channel is reported, the others still send" || fail "notify: failure $(cat "$W/notify2.txt")"
"$SRV" --data-dir "$D" team notify payments --email ops@payments.lan --webhook "http://127.0.0.1:$HOOKP/hook" >/dev/null
"$SRV" --data-dir "$D" notify run > "$W/notify3.txt"
[ "$(wc -l < "$W/hooks.txt")" = 2 ] && tail -1 "$W/hooks.txt" | jq -e '[.certificates[].name] == ["soon2.payments.lan"]' >/dev/null && ! grep -q email "$W/notify3.txt" \
  && ok "notify: what failed is retried on the next run (and only that)" || fail "notify: retry $(cat "$W/notify3.txt")"
"${C[@]}" "${AUTH[@]}" "$U/api/v1/audit?action=notify." | jq -e 'any(.[]; .action=="notify.sent") and any(.[]; .action=="notify.failed" and .outcome=="failed")' >/dev/null \
  && ok "audit: notifications sent and failed" || fail "audit: notify"
"$SRV" --data-dir "$D" notify test --team payments | contains 'webhook.*sent' && tail -1 "$W/hooks.txt" | jq -e '.event == "notario.test"' >/dev/null && ok "notify test" || fail "notify test"

# 6h. web forms: users, teams, members and notifications, as the admin and as a team admin
csrf() { "${C[@]}" -b "$1" "$U/settings" | grep -o 'name="csrf" value="[^"]*"' | head -1 | cut -d'"' -f4; }
pw() { sed -n 's/.*<pre><code>\([^<]*\)<\/code><\/pre>.*/\1/p' "$1" | head -1; }
uid() { "${C[@]}" -b "$CJ" "$U/admin/users" | grep -o "admin/users/[0-9]*/password\" class=\"inline\" data-confirm=\"Set a new random password for $1?" | cut -d/ -f3; }
XC=$(csrf "$CJ") CC="$W/carol.cookies"
"${C[@]}" -b "$CJ" --data-urlencode "csrf=$XC" -d "username=carol" "$U/admin/users" > "$W/users.html"
CPW=$(pw "$W/users.html")
[ -n "$CPW" ] && grep -q 'Password for carol (shown once)' "$W/users.html" && ok "web: create a user (password shown once)" || fail "web: create user"
"${C[@]}" -b "$CJ" --data-urlencode "csrf=$XC" -d "username=bad name" "$U/admin/users" | contains 'invalid user name' && ok "web: invalid user name refused" || fail "web: user name"
"${C[@]}" -b "$CJ" --data-urlencode "csrf=$XC" -d "username=carol" "$U/admin/users" | contains 'already exists' && ok "web: duplicate user refused" || fail "web: duplicate user"
CID=$(uid carol) AID=$(uid admin)
[ "$(code -c "$CC" -d "username=carol&password=$CPW&next=/" "$U/login")" = 303 ] && ok "web: the new user logs in" || fail "web: carol login"
"${C[@]}" -b "$CJ" -o /dev/null --data-urlencode "csrf=$XC" -d admin=1 "$U/admin/users/$CID/admin"
[ "$(code -b "$CC" "$U/admin/users")" = 200 ] && ok "web: make admin (applies to a live session)" || fail "web: make admin"
"${C[@]}" -b "$CJ" -o /dev/null --data-urlencode "csrf=$XC" -d admin=0 "$U/admin/users/$CID/admin"
[ "$(code -b "$CC" "$U/admin/users")" = 403 ] && ok "web: remove admin" || fail "web: remove admin"
"${C[@]}" -b "$CJ" --data-urlencode "csrf=$XC" -d admin=0 "$U/admin/users/$AID/admin" | contains 'last enabled administrator' && ok "web: the last admin can't be demoted" || fail "web: last admin"
"${C[@]}" -b "$CJ" -o /dev/null --data-urlencode "csrf=$XC" "$U/admin/users/$CID/disable"
[ "$(code -b "$CC" "$U/")" = 303 ] && ok "web: disable a user" || fail "web: disable"
"${C[@]}" -b "$CJ" -o /dev/null --data-urlencode "csrf=$XC" "$U/admin/users/$CID/enable"
"${C[@]}" -b "$CJ" --data-urlencode "csrf=$XC" "$U/admin/users/$CID/password" > "$W/reset.html"
CPW2=$(pw "$W/reset.html")
[ "$(code -d "username=carol&password=$CPW&next=/" "$U/login")" = 401 ] && [ "$(code -c "$CC" -d "username=carol&password=$CPW2&next=/" "$U/login")" = 303 ] \
  && ok "web: enable + reset password (old one stops working)" || fail "web: reset password"
LOC=$("${C[@]}" -b "$CJ" -o /dev/null -w '%{redirect_url}' --data-urlencode "csrf=$XC" --data-urlencode $'names=*.ops.lan\n10.30.0.0/16' -d 'name=ops&profile=tls-server&max_days=30&description=Operations' "$U/teams")
OPS=$(echo "$LOC" | sed -n 's#.*/teams/\([0-9]*\)?created=1#\1#p')
[ -n "$OPS" ] && "${C[@]}" -b "$CJ" "$U/teams/$OPS" | contains 'profiles: tls-server · names: \*.ops.lan, 10.30.0.0/16 · ≤ 30 days' && ok "web: create a team" || fail "web: create team ($LOC)"
"${C[@]}" -b "$CJ" --data-urlencode "csrf=$XC" -d 'name=bad&names=a.*.lan' "$U/teams" | contains 'only allowed as a leading' && ok "web: invalid team pattern refused" || fail "web: team pattern"
"${C[@]}" -b "$CJ" --data-urlencode "csrf=$XC" -d 'name=ops&names=*.x.lan' "$U/teams" | contains 'already exists' && ok "web: duplicate team refused" || fail "web: duplicate team"
"${C[@]}" -b "$CJ" --data-urlencode "csrf=$XC" --data-urlencode $'names=*.ops.lan\n*.infra.lan' -d 'profile=tls-server&max_days=30' "$U/teams/$OPS" | contains 'names: \*.ops.lan, \*.infra.lan' && ok "web: update a team's names" || fail "web: update team"
"${C[@]}" -b "$CJ" --data-urlencode "csrf=$XC" -d 'username=nobody&role=viewer' "$U/teams/$OPS/members" | contains 'No user named .*nobody' && ok "web: unknown member refused" || fail "web: unknown member"
"${C[@]}" -b "$CJ" -o /dev/null --data-urlencode "csrf=$XC" -d 'username=carol&role=admin' "$U/teams/$OPS/members"
CC2=$(csrf "$CC")
[ "$(code -b "$CC" --data-urlencode "csrf=$CC2" -d 'names=*.lan' "$U/teams/$OPS")" = 403 ] && ok "web: a team admin can't change the team's names" || fail "web: team admin policy"
"${C[@]}" -b "$CC" -o /dev/null --data-urlencode "csrf=$CC2" -d 'username=bob&role=viewer' "$U/teams/$OPS/members"
"${C[@]}" -b "$CC" -o /dev/null --data-urlencode "csrf=$CC2" -d 'username=bob&role=operator' "$U/teams/$OPS/members"
"$SRV" --data-dir "$D" user list | contains '^bob .*ops:operator' && ok "web: a team admin adds a member and changes the role" || fail "web: team admin members"
"${C[@]}" -b "$CC" -o /dev/null --data-urlencode "csrf=$CC2" "$U/teams/$OPS/members/$(uid bob)/remove"
! "$SRV" --data-dir "$D" user list | contains '^bob .*ops:' && ok "web: a team admin removes a member" || fail "web: remove member"
[ "$(code -b "$CC" --data-urlencode "csrf=$CC2" -d 'username=bob&role=admin' "$U/teams/1/members")" = 404 ] && ok "web: a team admin can't touch other teams" || fail "web: other team"
"${C[@]}" -b "$CC" --data-urlencode "csrf=$CC2" -d 'emails=ops@ops.lan&webhook_url=http://10.0.0.1/x&webhook_kind=slack&endpoints=1' "$U/teams/$OPS/notify" | contains 'is not allowed' \
  && ok "web: team webhook outside the allow-list refused" || fail "web: notify SSRF"
"${C[@]}" -b "$CC" --data-urlencode "csrf=$CC2" -d "emails=ops@ops.lan&webhook_url=http://127.0.0.1:$HOOKP/hook&webhook_kind=slack&endpoints=1" "$U/teams/$OPS/notify" | contains 'Notification settings saved' \
  && ok "web: team notification settings" || fail "web: notify settings"
"${C[@]}" -b "$CC" --data-urlencode "csrf=$CC2" "$U/teams/$OPS/notify/test" | contains 'Test sent' && tail -1 "$W/hooks.txt" | jq -e '.text | contains("Test notification for team ops")' >/dev/null \
  && ok "web: send test (Slack format)" || fail "web: send test"
"${C[@]}" -b "$CC" "$U/settings" | contains "/teams/$OPS\">ops</a>" && ok "web: settings list the user's teams" || fail "web: settings teams"
[ "$(code -b "$CC" "$U/certs/$PAY")" = 404 ] && ! "${C[@]}" -b "$CA" "$U/certs/$PAY" | contains 'web:carol' && ! "${C[@]}" -b "$CA" "$U/audit" | contains 'web:carol' \
  && "${C[@]}" -b "$CJ" "$U/certs/$PAY" | contains 'web:carol' && ok "probing another team's certificate is visible to admins only" || fail "history: probe visibility"
"${C[@]}" -b "$CJ" -o /dev/null --data-urlencode "csrf=$XC" "$U/teams/$OPS/delete"
[ "$(code -b "$CC" "$U/teams/$OPS")" = 404 ] && ! "${C[@]}" -b "$CJ" "$U/teams" | contains ">ops<" && ok "web: delete a team" || fail "web: delete team"
kill $HPID $MPID 2>/dev/null || true

# 6i. audit forwarding: RFC 5424 over TLS to a catcher with its own CA (like usiemd's)
SYSP=18514
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$W/siem-ca.key" -out "$W/siem-ca.pem" -days 2 \
  -subj /CN=e2e-siem-ca -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$W/siem.key" -out "$W/siem.csr" -subj /CN=siem.lan 2>/dev/null
printf 'subjectAltName=DNS:siem.lan\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' > "$W/siem.ext"
openssl x509 -req -in "$W/siem.csr" -CA "$W/siem-ca.pem" -CAkey "$W/siem-ca.key" -CAcreateserial -days 2 -extfile "$W/siem.ext" -out "$W/siem.pem" 2>/dev/null
cat > "$W/syslog.py" <<'PY'
import socket, ssl, sys
port, cert, key, out = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(cert, key)
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port)); srv.listen(5)
while True:
    raw, _ = srv.accept()
    try:
        c = ctx.wrap_socket(raw, server_side=True)
    except (ssl.SSLError, OSError):
        raw.close(); continue
    buf = b""
    while True:
        try:
            d = c.recv(65536)
        except (ssl.SSLError, OSError):
            break
        if not d:
            break
        buf += d
        while b" " in buf:
            n, rest = buf.split(b" ", 1)
            if not n.isdigit():
                sys.exit("not octet-counted: %r" % buf[:40])
            if len(rest) < int(n):
                break
            with open(out, "ab") as f:
                f.write(rest[:int(n)] + b"\n")
            buf = rest[int(n):]
    c.close()
PY
start_syslog() {
  python3 -I "$W/syslog.py" $SYSP "$W/siem.pem" "$W/siem.key" "$W/syslog.txt" & YPID=$!
  for _ in $(seq 100); do (: < "/dev/tcp/127.0.0.1/$SYSP") 2>/dev/null && break; sleep 0.1; done
}
# Wait up to 60 s for a pattern in a file.
wait_for() { for _ in $(seq 300); do grep -q "$1" "$2" 2>/dev/null && return 0; sleep 0.2; done; return 1; }
start_syslog
trap 'kill $SPID $YPID 2>/dev/null || true' EXIT
printf '\n[audit.forward]\nenabled = true\ntarget = "127.0.0.1:%s"\nserver_name = "siem.lan"\nca_file = "%s"\n' $SYSP "$W/siem-ca.pem" >> "$D/config.toml"
kill $SPID; wait $SPID 2>/dev/null || true
"$SRV" --data-dir "$D" serve >> "$W/server.log" 2>&1 &
SPID=$!
for _ in $(seq 300); do curl -fsS "http://127.0.0.1:$HTTP/health" >/dev/null 2>&1 && break; sleep 0.2; done
"${C[@]}" "${AUTH[@]}" -d '{"common_name":"fwd.lan","days":30}' "$U/api/v1/certificates" >/dev/null
wait_for '"event.action":"cert.issue"' "$W/syslog.txt" && ok "forward: an API issuance reaches the syslog receiver over TLS" || fail "forward: nothing received $(tail -5 "$W/server.log")"
L=$(grep -m1 '"event.action":"cert.issue"' "$W/syslog.txt")
RE='^<110>1 [0-9-]+T[0-9:]+Z ca\.lan notario [0-9]+ cert\.issue - \{'
[[ "$L" =~ $RE ]] && ok "forward: RFC 5424 header (facility audit, MSGID = action)" || fail "forward: header '$L'"
jq -e '.["event.dataset"] == "notario.audit" and .["notario.actor"] == "token:e2e" and .["user.name"] == "e2e" and .["event.outcome"] == "success" and (.["event.id"] | test("^[0-9]+$")) and .["notario.detail"].cn == "fwd.lan"' <<<"${L#* - }" >/dev/null \
  && ok "forward: flat ECS fields in the JSON body" || fail "forward: body '${L#* - }'"
! grep -q 'auth.password_change' "$W/syslog.txt" && ok "forward: enabling it does not resend the history" || fail "forward: history was sent"
echo "frank-password-123" | "$SRV" --data-dir "$D" user add frank --password-stdin >/dev/null
wait_for '"event.action":"user.create".*"notario.target":"frank"\|"notario.target":"frank".*"event.action":"user.create"' "$W/syslog.txt" \
  && ok "forward: events written by the CLI are sent too" || fail "forward: CLI event"
kill $YPID; wait $YPID 2>/dev/null || true
"$SRV" --data-dir "$D" user disable frank >/dev/null
"$SRV" --data-dir "$D" audit forward-cursor | contains 'Waiting: *[1-9]' && ok "forward: events wait while the receiver is down" || fail "forward: cursor $("$SRV" --data-dir "$D" audit forward-cursor)"
met() { curl -fsS -H "Authorization: Bearer $(cat "$W/metrics-token")" "http://127.0.0.1:$MET/metrics"; }
for _ in $(seq 150); do met | contains '^notario_audit_forward_errors_total{stage="connect"} [1-9]' && break; sleep 0.2; done
met | contains '^notario_audit_forward_errors_total{stage="connect"} [1-9]' && met | contains '^notario_audit_forward_connected 0$' \
  && ok "metrics: the forwarder reports the receiver down" || fail "metrics: forward errors $(met | grep forward)"
start_syslog
wait_for '"event.action":"user.disable"' "$W/syslog.txt" && ok "forward: sent after the receiver is back (nothing lost)" || fail "forward: event lost during the outage"
for _ in $(seq 50); do "$SRV" --data-dir "$D" audit forward-cursor | contains 'Waiting: *0 ' && break; sleep 0.2; done
"$SRV" --data-dir "$D" audit forward-cursor | contains 'Waiting: *0 ' && ok "audit forward-cursor: nothing waiting" || fail "forward-cursor: $("$SRV" --data-dir "$D" audit forward-cursor)"
met > "$W/metrics-fwd.txt"
awk '/^notario_audit_forward_sent_total / {ok=$2>=3} END {exit !ok}' "$W/metrics-fwd.txt" && contains '^notario_audit_forward_lag_events 0$' < "$W/metrics-fwd.txt" \
  && contains '^notario_audit_forward_connected 1$' < "$W/metrics-fwd.txt" \
  && ok "metrics: audit forwarding sent, lag and connection" || fail "metrics: forwarding $(grep forward "$W/metrics-fwd.txt")"
kill $YPID 2>/dev/null || true

# 6j. two-factor login (TOTP) for local accounts
# RFC 6238 with the python3 standard library; the optional second argument shifts the step.
totp() { python3 -I -c 'import base64,hashlib,hmac,struct,sys,time
k=sys.argv[1]; s=base64.b32decode(k+"="*(-len(k)%8)); t=int(time.time())//30+int(sys.argv[2])
h=hmac.new(s,struct.pack(">Q",t),hashlib.sha1).digest(); o=h[-1]&15
print("%06d"%((struct.unpack(">I",h[o:o+4])[0]&0x7fffffff)%1000000))' "$1" "${2:-0}"; }
restart_server() {
  kill $SPID; wait $SPID 2>/dev/null || true
  "$SRV" --data-dir "$D" serve >> "$W/server.log" 2>&1 &
  SPID=$!
  for _ in $(seq 300); do curl -fsS "http://127.0.0.1:$HTTP/health" >/dev/null 2>&1 && break; sleep 0.2; done
}
# Log in with the password; prints where the server sends the browser.
pwlogin() { "${C[@]}" -c "$1" -o /dev/null -w '%{redirect_url}' -d "username=$2&password=$3&next=${4:-/}" "$U/login"; }
second() { "${C[@]}" -b "$1" -c "$1" -o /dev/null -w '%{redirect_url}' --data-urlencode "code=$2" "$U/login/2fa"; }
# Turn TOTP on for the session in jar $1 (password $2); sets SEC and RC (recovery codes).
enrol() {
  local x; x=$(csrf "$1")
  "${C[@]}" -b "$1" --data-urlencode "csrf=$x" --data-urlencode "password=$2" "$U/settings/mfa/start" > "$W/mfa-start.html"
  SEC=$(sed -n 's/.*id="totp-secret">\([A-Z2-7]*\)<.*/\1/p' "$W/mfa-start.html")
  "${C[@]}" -b "$1" --data-urlencode "csrf=$x" --data-urlencode "code=$(totp "$SEC")" "$U/settings/mfa/confirm" > "$W/mfa-on.html"
  mapfile -t RC < <(sed -n '/id="recovery-codes"/,/<\/code>/p' "$W/mfa-on.html" | grep -ow '[a-z2-7]\{5\}-[a-z2-7]\{5\}')
}
MPW=mia-password-123 M1="$W/mia1.cookies" M2="$W/mia2.cookies" M3="$W/mia3.cookies" M4="$W/mia4.cookies"
echo "$MPW" | "$SRV" --data-dir "$D" user add mia --password-stdin >/dev/null
pwlogin "$M1" mia "$MPW" >/dev/null
XM=$(csrf "$M1")
"${C[@]}" -b "$M1" --data-urlencode "csrf=$XM" -d "password=wrong" "$U/settings/mfa/start" | contains 'Password is wrong' \
  && ok "mfa: setting it up needs the password" || fail "mfa: setup without the password"
enrol "$M1" "$MPW"
[ ${#SEC} = 32 ] && grep -q '<svg' "$W/mfa-start.html" && ok "mfa: setup shows a QR code (inline SVG) and the key" || fail "mfa: setup page (secret '$SEC')"
[ ${#RC[@]} = 10 ] && contains 'Two-factor login is on' < "$W/mfa-on.html" && ok "mfa: a code turns it on; 10 recovery codes shown" || fail "mfa: confirm (${#RC[@]} codes)"
"${C[@]}" -b "$M1" "$U/settings" > "$W/mfa-settings.html"
! grep -q 'id="recovery-codes"' "$W/mfa-settings.html" && contains 'Recovery codes left: <strong>10<' < "$W/mfa-settings.html" \
  && ok "mfa: recovery codes are shown only once" || fail "mfa: settings after setup"
LOC=$(pwlogin "$M2" mia "$MPW" /certs)
[[ "$LOC" == */login/2fa ]] && grep -q notario_2fa "$M2" && ! grep -q notario_session "$M2" && [ "$(code -b "$M2" "$U/")" = 303 ] \
  && ok "mfa: the password alone opens no session (second step)" || fail "mfa: password step went to '$LOC'"
[ "$(code -b "$M2" -c "$M2" -d "code=abcdef" "$U/login/2fa")" = 401 ] && ok "mfa: a wrong code is refused" || fail "mfa: wrong code"
C1=$(totp "$SEC" 1)
[[ "$(second "$M2" "$C1")" == */certs ]] && [ "$(code -b "$M2" "$U/certs")" = 200 ] && ok "mfa: the right code logs in and goes to next" || fail "mfa: code login"
pwlogin "$M3" mia "$MPW" >/dev/null
[ "$(code -b "$M3" -c "$M3" --data-urlencode "code=$C1" "$U/login/2fa")" = 401 ] && ok "mfa: a code works only once" || fail "mfa: code replay accepted"
[[ "$(second "$M3" "${RC[0]^^}")" == */ ]] && [ "$(code -b "$M3" "$U/")" = 200 ] && ok "mfa: a recovery code logs in" || fail "mfa: recovery code"
pwlogin "$M4" mia "$MPW" >/dev/null
[ "$(code -b "$M4" -c "$M4" --data-urlencode "code=${RC[0]}" "$U/login/2fa")" = 401 ] && ok "mfa: a recovery code works only once" || fail "mfa: recovery code reused"
"${C[@]}" "${AUTH[@]}" "$U/api/v1/audit?limit=1000" > "$W/audit-mfa.json"
jq -e 'any(.[]; .action=="mfa.enroll" and .target=="mia")
  and any(.[]; .action=="auth.login" and .target=="mia" and .outcome=="ok" and .detail.mfa=="totp")
  and any(.[]; .action=="auth.login" and .target=="mia" and .outcome=="failed" and .detail.reason=="mfa")
  and any(.[]; .action=="mfa.recovery_used" and .target=="mia" and .detail.left==9)' "$W/audit-mfa.json" >/dev/null \
  && ok "audit: mfa.enroll, logins with mfa, wrong codes, recovery use" || fail "audit: mfa events"
"$SRV" --data-dir "$D" user list | grep '^mia ' | contains 'mfa' && "${C[@]}" -b "$CJ" "$U/admin/users" | contains '>2FA<' \
  && ok "mfa: user list and the Users page show it" || fail "mfa: user lists"
XM=$(csrf "$M2")
"${C[@]}" -b "$M2" --data-urlencode "csrf=$XM" -d "password=$MPW" --data-urlencode "code=${RC[1]}" "$U/settings/mfa/disable" | contains 'Two-factor login is off' \
  && [[ "$(pwlogin "$M4" mia "$MPW")" == */ ]] && grep -q notario_session "$M4" && ok "mfa: turned off in Settings (password + recovery code)" || fail "mfa: disable"
enrol "$M4" "$MPW"
"$SRV" --data-dir "$D" user reset-mfa mia | contains 'off for mia' && [ "$(code -b "$M4" "$U/")" = 303 ] \
  && [[ "$(pwlogin "$M4" mia "$MPW")" == */ ]] && ok "user reset-mfa: off, sessions ended, the password alone works" || fail "user reset-mfa"
if "$SRV" --data-dir "$D" user reset-mfa mia >/dev/null 2>&1; then fail "reset-mfa without 2FA succeeded"; else ok "user reset-mfa refuses a user without 2FA"; fi
# require_mfa_for_admins: a password-only administrator session acts as a plain user.
echo "ada-password-123" | "$SRV" --data-dir "$D" user add ada --admin --password-stdin >/dev/null
printf '\n[auth]\nrequire_mfa_for_admins = true\n' >> "$D/config.toml"
restart_server
AJ="$W/ada.cookies"
pwlogin "$AJ" ada ada-password-123 >/dev/null
[ "$(code -b "$AJ" "$U/admin/users")" = 403 ] && "${C[@]}" -b "$AJ" "$U/settings" | contains 'Administrator rights need two-factor login' \
  && ok "require_mfa_for_admins: no admin rights without a second factor" || fail "require_mfa_for_admins: admin page"
enrol "$AJ" ada-password-123
[ "$(code -b "$AJ" "$U/admin/users")" = 200 ] && ok "require_mfa_for_admins: setting it up restores admin rights at once" || fail "require_mfa_for_admins: after setup"
ADA=$("${C[@]}" -b "$AJ" "$U/admin/users" | grep -o 'admin/users/[0-9]*/mfa-reset" class="inline" data-confirm="Turn two-factor login off for ada?' | cut -d/ -f3)
"${C[@]}" -b "$AJ" --data-urlencode "csrf=$(csrf "$AJ")" "$U/admin/users/$ADA/mfa-reset" | contains 'Two-factor login is off for ada' \
  && [ "$(code -b "$AJ" "$U/")" = 303 ] && ok "web: an administrator resets 2FA (sessions end)" || fail "web: mfa reset (id '$ADA')"
sed -i '/^\[auth\]$/,/^require_mfa_for_admins/d' "$D/config.toml"
restart_server
"${C[@]}" "${AUTH[@]}" "$U/api/v1/audit?action=mfa.reset" | jq -e 'any(.[]; .target=="mia" and .actor=="cli")' >/dev/null \
  && "${C[@]}" "${AUTH[@]}" "$U/api/v1/audit?action=mfa.reset" | jq -e 'any(.[]; .target=="ada" and .actor=="web:ada")' >/dev/null \
  && ok "audit: mfa.reset by the CLI and the web" || fail "audit: mfa.reset"

# 7. docs, installers, skill
python3 scripts/check-docs.py >"$W/check-docs.txt" && ok "repository docs: every link, image and anchor resolves" || fail "repository docs: $(cat "$W/check-docs.txt")"
curl -fsS "http://127.0.0.1:$HTTP/install/linux.sh" -o "$W/linux.sh" && sh -n "$W/linux.sh" && ok "linux.sh is valid sh" || fail "linux.sh is valid sh"
grep -q "$(openssl x509 -in "$W/root/root.crt" -outform DER | sha256sum | cut -d' ' -f1)" "$W/linux.sh" && ok "linux.sh pins the root SHA-256" || fail "linux.sh pins the root SHA-256"
curl -fsS "http://127.0.0.1:$HTTP/install/windows.ps1" | contains "$(openssl x509 -in "$W/root/root.crt" -noout -fingerprint -sha1 | cut -d= -f2 | tr -d :)" && ok "windows.ps1 pins the root thumbprint" || fail "windows.ps1 pins the root thumbprint"
curl -fsS "http://127.0.0.1:$HTTP/install/windows.ps1" -o "$W/windows.ps1"
grep -qF "\$HttpsUrl = 'https://ca.lan:$HTTPS'" "$W/windows.ps1" && grep -qF '$HttpsUrl/downloads/notario-windows-x86_64.exe' "$W/windows.ps1" \
  && ok "windows.ps1 -Cli downloads over HTTPS" || fail "windows.ps1 -Cli URL"
"${C[@]}" "$U/install" | contains -- "--web --fingerprint $(openssl x509 -in "$W/root/root.crt" -outform DER | sha256sum | cut -d' ' -f1)" \
  && "${C[@]}" "$U/install" | contains 'notario-linux-x86_64' && ok "install page: CLI downloads and login line" || fail "install page: CLI"
curl -fsS "http://127.0.0.1:$HTTP/skill/notario.zip" -o "$W/skill.zip" && unzip -l "$W/skill.zip" | contains 'notario/SKILL.md' && ok "skill zip" || fail "skill zip"
unzip -p "$W/skill.zip" notario/SKILL.md | head -3 | contains '^name: notario' && ok "SKILL.md front matter" || fail "SKILL.md front matter"
for t in overview trust services acme code-signing ssh api; do curl -fsS "http://127.0.0.1:$HTTP/docs/$t" | contains '<article' || fail "docs $t"; done
ok "docs pages render"

if command -v docker >/dev/null && docker image inspect debian:bookworm-slim >/dev/null 2>&1; then
  docker run --rm --network host --add-host ca.lan:127.0.0.1 -v "$W/linux.sh:/linux.sh:ro" -v "$NOTARIO:/expected-notario:ro" debian:bookworm-slim sh -c "
    set -e
    apt-get -qq update >/dev/null && apt-get -qq install -y curl ca-certificates >/dev/null 2>&1
    sh /linux.sh >/dev/null
    curl -fsS https://ca.lan:$HTTPS/health >/dev/null
    test ! -e /usr/local/bin/notario
    sh /linux.sh --uninstall >/dev/null
    if curl -fsS https://ca.lan:$HTTPS/health >/dev/null 2>&1; then exit 1; fi
    sh /linux.sh --cli >/dev/null 2>&1
    test -x /usr/local/bin/notario && cmp -s /usr/local/bin/notario /expected-notario
    sh /linux.sh --uninstall >/dev/null
    test -x /usr/local/bin/notario
    sh /linux.sh --uninstall --cli >/dev/null
    test ! -e /usr/local/bin/notario" \
  && ok "linux.sh installs and removes the root on Debian (curl trusts the CA only while installed), --cli installs the CLI" || fail "linux.sh in Debian"
else
  echo "SKIP linux.sh container test (needs docker and debian:bookworm-slim)"
fi

# 8. ACME with lego (EAB + http-01 on :$H01)
if [ "${SKIP_ACME:-0}" != 1 ] && command -v docker >/dev/null; then
  mkdir -p "$W/lego"
  LEGO=(docker run --rm --network host --add-host ca.lan:127.0.0.1 --user "$(id -u):$(id -g)"
        -v "$W/root/root.crt:/root.crt:ro" -v "$W/lego:/data" -e LEGO_CA_CERTIFICATES=/root.crt
        goacme/lego:v4.20.4 --server "https://ca.lan:$HTTPS/acme/directory" --path /data --email e2e@homelab.lan --http-timeout 120
        --eab --kid "$KID" --hmac "$HMAC")
  if "${LEGO[@]}" --accept-tos --domains app.localhost --http --http.port ":$H01" run > "$W/lego.log" 2>&1; then
    openssl verify -CAfile "$W/root/root.crt" -untrusted "$W/intermediate.crt" "$W/lego/certificates/app.localhost.crt" >/dev/null \
      && ok "lego obtained a certificate over ACME (EAB + http-01)" || fail "lego obtained a certificate over ACME (EAB + http-01)"
  else
    tail -30 "$W/lego.log"; fail "ACME issuance with lego"
  fi
  ACME_BY=$("${C[@]}" "${AUTH[@]}" "$U/api/v1/certificates?q=app.localhost" | jq -r '[.[] | select(.source == "acme")][0].requested_by')
  [[ "$ACME_BY" =~ ^acme:lego#[0-9]+$ ]] && ok "ACME cert names its account by EAB label ($ACME_BY)" || fail "ACME requested_by is '$ACME_BY'"
  "${C[@]}" -b "$CJ" "$U/certs?acme_account=${ACME_BY##*#}" | contains 'app.localhost' \
    && ok "web: per-account certificate list (/certs?acme_account=)" || fail "web: /certs?acme_account="
  if "${LEGO[@]}" --domains app.localhost --http --http.port ":$H01" renew --days 365 --no-random-sleep > "$W/lego-renew.log" 2>&1; then
    ok "lego renewed over ACME (existing account)"
  else
    tail -30 "$W/lego-renew.log"; fail "ACME renewal with lego"
  fi
  if "${LEGO[@]}" --domains app.localhost revoke > "$W/lego-revoke.log" 2>&1; then
    ok "lego revoked its certificate over ACME"
  else
    tail -20 "$W/lego-revoke.log"; fail "ACME revoke"
  fi
  # Team-bound ACME accounts: limited to the team's names, capped to its validity.
  "$SRV" --data-dir "$D" team create apps --names '*.apps.localhost' --max-days 30 >/dev/null
  TEAB=$("$SRV" --data-dir "$D" eab apps-lego --team apps)
  TKID=$(echo "$TEAB" | awk '/key id/ {print $4}'); THMAC=$(echo "$TEAB" | awk '/HMAC key/ {print $4}')
  mkdir -p "$W/lego-team"
  LEGOT=(docker run --rm --network host --add-host ca.lan:127.0.0.1 --user "$(id -u):$(id -g)"
        -v "$W/root/root.crt:/root.crt:ro" -v "$W/lego-team:/data" -e LEGO_CA_CERTIFICATES=/root.crt
        goacme/lego:v4.20.4 --server "https://ca.lan:$HTTPS/acme/directory" --path /data --email team@homelab.lan
        --eab --kid "$TKID" --hmac "$THMAC" --accept-tos --http --http.port ":$H01")
  if "${LEGOT[@]}" --domains web.apps.localhost run > "$W/lego-team.log" 2>&1; then
    ! openssl x509 -in "$W/lego-team/certificates/web.apps.localhost.crt" -noout -checkend $((31 * 86400)) >/dev/null \
      && ok "ACME with a team EAB key: issued, validity capped to the team's 30 days" || fail "ACME team validity cap"
  else
    tail -30 "$W/lego-team.log"; fail "ACME issuance with a team EAB key"
  fi
  if "${LEGOT[@]}" --domains other.localhost run > "$W/lego-team2.log" 2>&1; then
    fail "ACME team account issued a name outside its team"
  else
    grep -qi rejectedIdentifier "$W/lego-team2.log" && ok "ACME team account: name outside the team → rejectedIdentifier" || fail "ACME team account: outside name"
  fi
  if command -v python3 >/dev/null && python3 -I -c 'import cryptography' 2>/dev/null; then
    TEAM_KID="$TKID" TEAM_HMAC="$THMAC" TEAM_SUFFIX=apps.localhost \
      python3 -I scripts/acme_probe.py "https://127.0.0.1:$HTTPS" "$W/root/root.crt" "$KID" "$HMAC" "$DNSP" && ok "ACME negative tests (acme_probe.py)" || fail "ACME negative tests"
  fi
  CSRF=$("${C[@]}" -b "$CJ" "$U/acme-admin" | grep -o 'name="csrf" value="[^"]*"' | head -1 | cut -d'"' -f4)
  "${C[@]}" -b "$CJ" -o /dev/null --data-urlencode "csrf=$CSRF" "$U/acme-admin/eab/$TKID/delete"
  "${C[@]}" "${AUTH[@]}" "$U/api/v1/audit?action=acme.account.deactivate" | jq -e --arg k "$TKID" 'any(.[]; .detail.eab_deleted == $k)' >/dev/null \
    && ok "deleting an EAB key deactivates its accounts" || fail "EAB delete: accounts"
  if "${LEGOT[@]}" --domains web2.apps.localhost run > "$W/lego-team3.log" 2>&1; then fail "a deactivated team account could still order"; else ok "ACME: the deactivated account cannot order"; fi
  if "${LEGO[@]}" --domains evil.example.com --http --http.port ":$H01" run > "$W/lego-policy.log" 2>&1; then
    fail "ACME issued a name outside the allowed suffixes"
  else
    grep -qi rejectedIdentifier "$W/lego-policy.log" && ok "ACME rejects names outside the allowed suffixes" || fail "ACME rejects names outside the allowed suffixes"
  fi
fi

# 9. Real client IPs behind a proxy: PROXY protocol on HTTPS, X-Real-IP on HTTP
kill $SPID; wait $SPID 2>/dev/null || true
sed -i 's/^https_proxy_protocol = false$/https_proxy_protocol = true/' "$D/config.toml"
grep -q '^https_proxy_protocol = true' "$D/config.toml" || fail "enable https_proxy_protocol"
"$SRV" --data-dir "$D" serve > "$W/server2.log" 2>&1 &
SPID=$!
for _ in $(seq 300); do curl -fsS "http://127.0.0.1:$HTTP/health" >/dev/null 2>&1 && break; sleep 0.2; done
"${C[@]}" --haproxy-clientip 203.0.113.7 "$U/install" >/dev/null && sleep 0.3 && sed 's/\x1b\[[0-9;]*m//g' "$W/server2.log" | contains 'client=203.0.113.7 .*path=/install'  \
  && ok "HTTPS with a PROXY v1 header logs the announced client IP" || fail "HTTPS with a PROXY v1 header logs the announced client IP"
if "${C[@]}" -o /dev/null "$U/health" 2>/dev/null; then fail "HTTPS without a PROXY header was accepted"; else ok "HTTPS without a PROXY header is refused"; fi
curl -fsS -H 'X-Real-IP: 198.51.100.9' "http://127.0.0.1:$HTTP/ca/root.crt" >/dev/null && sleep 0.3 && sed 's/\x1b\[[0-9;]*m//g' "$W/server2.log" | contains 'client=198.51.100.9 .*path=/ca/root.crt'  \
  && ok "HTTP X-Real-IP from a trusted proxy is used" || fail "HTTP X-Real-IP from a trusted proxy is used"

# 10. Intermediate key on a PKCS#11 token (SoftHSM2): a second server, its own data dir
SOFTHSM2_UTIL=${SOFTHSM2_UTIL:-$(command -v softhsm2-util || true)}
if [ -z "${SOFTHSM2_MODULE:-}" ]; then
  for m in /usr/lib/softhsm/libsofthsm2.so /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so /usr/lib64/pkcs11/libsofthsm2.so /usr/local/lib/softhsm/libsofthsm2.so; do
    [ -e "$m" ] && SOFTHSM2_MODULE=$m && break
  done
fi
if [ -n "$SOFTHSM2_UTIL" ] && [ -n "${SOFTHSM2_MODULE:-}" ]; then
  mkdir -p "$W/softhsm/tokens"
  printf 'directories.tokendir = %s\nobjectstore.backend = file\nlog.level = ERROR\n' "$W/softhsm/tokens" > "$W/softhsm/softhsm2.conf"
  export SOFTHSM2_CONF="$W/softhsm/softhsm2.conf"
  "$SOFTHSM2_UTIL" --module "$SOFTHSM2_MODULE" --init-token --free --label e2e-ca --pin 246810 --so-pin 13579135 >/dev/null
  printf '246810\n' > "$W/softhsm/pin"
  # Ports the OS says are free: fixed ones collided with other servers on a shared machine.
  free_port() { python3 -I -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }
  HD="$W/data-hsm" HHTTP=$(free_port) HHTTPS=$(free_port)
  NOTARIO_PKCS11_PIN_FILE="$W/softhsm/pin" "$SRV" --data-dir "$HD" init --hostname ca.lan --extra-name 127.0.0.1 \
    --http-listen 127.0.0.1:$HHTTP --https-listen 127.0.0.1:$HHTTPS \
    --pkcs11-module "$SOFTHSM2_MODULE" --pkcs11-token e2e-ca --pkcs11-pin-file "$W/softhsm/pin" > "$W/init-hsm.txt"
  [ ! -e "$HD/intermediate.key" ] && grep -q '^backend = "pkcs11"' "$HD/config.toml" && ok "pkcs11 init: no key file, token backend in config.toml" || fail "pkcs11 init: no key file, token backend in config.toml"
  if NOTARIO_PKCS11_PIN_FILE="$W/softhsm/pin" "$SRV" --data-dir "$HD" init --hostname ca.lan \
      --pkcs11-module "$SOFTHSM2_MODULE" --pkcs11-token e2e-ca >/dev/null 2>&1; then
    fail "a second pkcs11 init over the same data dir was accepted"
  else ok "a second init over a token-backed data dir is refused"; fi
  "$NOTARIO" root sign-intermediate --dir "$W/root" --csr "$HD/intermediate.csr" --out "$W/intermediate-hsm.crt" >/dev/null
  "$SRV" --data-dir "$HD" import-intermediate --cert "$W/intermediate-hsm.crt" --root "$W/root/root.crt" >/dev/null \
    && ok "import-intermediate matches the certificate against the token key" || fail "import-intermediate with the token key"
  "$SRV" --data-dir "$HD" status | contains "PKCS#11, token 'e2e-ca', key 'notario-intermediate'" && ok "status shows the token key" || fail "status shows the token key"
  # The TSA follows the intermediate onto the token too.
  "$SRV" --data-dir "$HD" tsa init --key-type ecdsa-p384 --key-label notario-tsa-e2e > "$W/tsa-hsm.txt"
  [ ! -e "$HD/tsa.key" ] && grep -q 'key_label = "notario-tsa-e2e"' "$HD/config.toml" && contains "token 'e2e-ca', key 'notario-tsa-e2e'" < "$W/tsa-hsm.txt" \
    && ok "pkcs11: tsa init puts the TSA key on the intermediate's token ([keys.tsa])" || fail "pkcs11: tsa init $(cat "$W/tsa-hsm.txt")"
  # So does the OCSP responder.
  "$SRV" --data-dir "$HD" ocsp init --key-label notario-ocsp-e2e > "$W/ocsp-hsm.txt"
  [ ! -e "$HD/ocsp.key" ] && grep -q 'key_label = "notario-ocsp-e2e"' "$HD/config.toml" && contains "token 'e2e-ca', key 'notario-ocsp-e2e'" < "$W/ocsp-hsm.txt" \
    && grep -q '^\[keys.ocsp\]' "$HD/config.toml" \
    && ok "pkcs11: ocsp init puts the OCSP key on the intermediate's token ([keys.ocsp])" || fail "pkcs11: ocsp init $(cat "$W/ocsp-hsm.txt")"
  "$SRV" --data-dir "$HD" signing-key create hsm-sign --pkcs11 --key-type ecdsa-p256 --cn "HSM Code Signing" > "$W/sk-hsm.txt"
  "$SRV" --data-dir "$HD" signing-key show hsm-sign > "$W/sk-hsm-show.txt"
  contains "PKCS#11, token 'e2e-ca', key 'notario-sign-hsm-sign'" < "$W/sk-hsm.txt" && contains 'the key opens and matches the certificate' < "$W/sk-hsm-show.txt" \
    && ok "pkcs11: a managed signing key generated on the token, reopened and checked against its certificate" || fail "pkcs11: signing key $(cat "$W/sk-hsm.txt" "$W/sk-hsm-show.txt")"
  HTOKEN=$("$SRV" --data-dir "$HD" token e2e-hsm)
  HSTOK=$("$SRV" --data-dir "$HD" token hsm-signer --scope sign --signing-key hsm-sign 2>/dev/null)
  printf '\n[metrics]\nenabled = true\nlisten = "127.0.0.1:19479"\n' >> "$HD/config.toml"
  "$SRV" --data-dir "$HD" serve > "$W/server-hsm.log" 2>&1 &
  HPID=$!
  trap 'kill $SPID $HPID 2>/dev/null || true' EXIT
  for _ in $(seq 300); do curl -fsS "http://127.0.0.1:$HHTTP/health" >/dev/null 2>&1 && break; sleep 0.2; done
  HC=(curl -fsS --cacert "$W/root/root.crt" --resolve "ca.lan:$HHTTPS:127.0.0.1")
  HU="https://ca.lan:$HHTTPS"
  "${HC[@]}" "$HU/health" >/dev/null && ok "pkcs11: the server's own HTTPS certificate was signed on the token" || fail "pkcs11: HTTPS with the token-signed server certificate"
  "${HC[@]}" -H "Authorization: Bearer $HTOKEN" -H 'Content-Type: application/json' \
    -d '{"common_name":"hsm.lan","days":30}' "$HU/api/v1/certificates" > "$W/issue-hsm.json"
  jq -r .certificate_pem "$W/issue-hsm.json" > "$W/leaf-hsm.pem"
  HSERIAL=$(jq -r .certificate.serial "$W/issue-hsm.json")
  openssl verify -CAfile "$W/root/root.crt" -untrusted "$W/intermediate-hsm.crt" -purpose sslserver "$W/leaf-hsm.pem" >/dev/null \
    && ok "pkcs11: issued certificate verifies (openssl)" || fail "pkcs11: issued certificate verifies (openssl)"
  "${HC[@]}" -H "Authorization: Bearer $HTOKEN" -H 'Content-Type: application/json' -d '{"reason":"superseded"}' \
    "$HU/api/v1/certificates/$HSERIAL/revoke" >/dev/null
  curl -fsS "http://127.0.0.1:$HHTTP/crl/intermediate.crl" -o "$W/hsm.crl"
  openssl crl -inform DER -in "$W/hsm.crl" -CAfile <(cat "$W/intermediate-hsm.crt" "$W/root/root.crt") -noout 2>&1 | contains 'verify OK' \
    && ok "pkcs11: CRL signature verifies against the intermediate" || fail "pkcs11: CRL signature verifies"
  openssl crl -inform DER -in "$W/hsm.crl" -noout -text | tr 'a-f' 'A-F' | contains "$(echo "$HSERIAL" | tr 'a-f' 'A-F')" \
    && ok "pkcs11: revoked serial is in the CRL" || fail "pkcs11: revoked serial is in the CRL"
  openssl x509 -in "$W/leaf-hsm.pem" -noout -ext authorityInfoAccess | contains "OCSP - URI:http://ca.lan:$HHTTP/ocsp" \
    && openssl ocsp -issuer "$W/intermediate-hsm.crt" -cert "$W/leaf-hsm.pem" -url "http://127.0.0.1:$HHTTP/ocsp" \
      -CAfile "$W/root/root.crt" -verify_other "$W/intermediate-hsm.crt" > "$W/ocsp-hsm-check.txt" 2>&1 \
    && contains 'Response verify OK' < "$W/ocsp-hsm-check.txt" && contains 'leaf-hsm.pem: revoked' < "$W/ocsp-hsm-check.txt" \
    && ok "pkcs11: an OCSP answer signed on the token verifies and says revoked" || fail "pkcs11: OCSP from the token $(cat "$W/ocsp-hsm-check.txt")"
  echo "timestamped on a token" > "$W/tsa-hsm.data"
  openssl ts -query -data "$W/tsa-hsm.data" -sha256 -cert -out "$W/tsa-hsm.tsq" 2>/dev/null
  curl -fsS -H 'Content-Type: application/timestamp-query' --data-binary @"$W/tsa-hsm.tsq" "http://127.0.0.1:$HHTTP/tsa" -o "$W/tsa-hsm.tsr"
  openssl ts -verify -data "$W/tsa-hsm.data" -in "$W/tsa-hsm.tsr" -CAfile "$W/root/root.crt" 2>/dev/null | contains 'Verification: OK' \
    && openssl ts -reply -in "$W/tsa-hsm.tsr" -token_out 2>/dev/null | openssl pkcs7 -inform DER -print 2>/dev/null | contains 'ecdsa-with-SHA384' \
    && ok "pkcs11: an ECDSA P-384 timestamp signed on the token verifies (openssl ts -verify)" || fail "pkcs11: timestamp from the token"
  printf 'signed on a token' > "$W/hsm-msg.bin"
  "${HC[@]}" -H "Authorization: Bearer $HSTOK" "$HU/api/v1/sign/keys/hsm-sign/cert" -o "$W/hsm-sign.pem"
  "${HC[@]}" -H "Authorization: Bearer $HSTOK" -H 'Content-Type: application/json' \
    -d "{\"key\":\"hsm-sign\",\"digest\":\"$(openssl dgst -sha256 -binary "$W/hsm-msg.bin" | base64 -w0)\",\"file_name\":\"hsm.exe\"}" \
    "$HU/api/v1/sign" | jq -r .signature | base64 -d > "$W/hsm-msg.sig"
  openssl dgst -sha256 -verify <(openssl x509 -in "$W/hsm-sign.pem" -pubkey -noout) -signature "$W/hsm-msg.sig" "$W/hsm-msg.bin" | contains 'Verified OK' \
    && ok "pkcs11: the signing API signs a digest with the key on the token (ECDSA P-256, openssl verifies)" || fail "pkcs11: signing API on the token"
  curl -fsS "http://127.0.0.1:19479/metrics" | contains 'key_backend="pkcs11"' && ok "pkcs11: metrics show the token key backend" || fail "pkcs11: metrics key backend"
  # The SSH CAs followed the intermediate onto the token: three keys, one token, one PIN.
  curl -fsS "http://127.0.0.1:$HHTTP/ssh/user_ca.pub" | contains '^ecdsa-sha2-nistp256 .* notario-ssh-user-ca@ca.lan$' \
    && ok "pkcs11: the SSH user CA is an ECDSA P-256 key on the token" || fail "pkcs11: SSH user CA on the token"
  [ ! -e "$HD/ssh_user_ca.key" ] && [ ! -e "$HD/ssh_host_ca.key" ] && grep -q "key_label = \"notario-ssh-host-ca\"" "$HD/config.toml" \
    && ok "pkcs11: no SSH key files, [keys.ssh_*] in config.toml" || fail "pkcs11: SSH key config"
  "$SRV" --data-dir "$HD" status | contains "SSH host CA: *ecdsa-sha2-nistp256 SHA256:.*token 'e2e-ca', key 'notario-ssh-host-ca'" \
    && ok "pkcs11: status loads the intermediate and both SSH CAs from one token" || fail "pkcs11: status with SSH keys on the token"
  kill $HPID; wait $HPID 2>/dev/null || true
  "$SRV" --data-dir "$HD" backup --out "$W/hsm-backup.tar.gz" > "$W/hsm-backup.txt"
  contains 'NOT in the backup: the intermediate key, the SSH user CA key, the SSH host CA key, the timestamp authority key' < "$W/hsm-backup.txt" && ! tar -tzf "$W/hsm-backup.tar.gz" | grep -qE '^(intermediate|ssh_user_ca|ssh_host_ca|tsa)\.key$' \
    && ok "pkcs11: backup warns that the token keys are not included" || fail "pkcs11: backup warning"
else
  echo "SKIP PKCS#11 checks (no softhsm2-util / libsofthsm2.so)"
fi

# 11. SSH certificate authorities: keys, public keys, backup, and `ssh init` on an older install
if command -v ssh-keygen >/dev/null; then
  curl -fsS "http://127.0.0.1:$HTTP/ssh/user_ca.pub" > "$W/ssh_user_ca.pub"
  curl -fsS "http://127.0.0.1:$HTTP/ssh/host_ca.pub" > "$W/ssh_host_ca.pub"
  UFP=$(ssh-keygen -l -f "$W/ssh_user_ca.pub" | awk '{print $2}')
  HFP=$(ssh-keygen -l -f "$W/ssh_host_ca.pub" | awk '{print $2}')
  ssh-keygen -l -f "$W/ssh_user_ca.pub" | contains 'notario-ssh-user-ca@ca.lan (ED25519)$' && ssh-keygen -l -f "$W/ssh_host_ca.pub" | contains '(ED25519)$' \
    && [ "$UFP" != "$HFP" ] && ok "init made two Ed25519 SSH CAs, served over HTTP (ssh-keygen)" || fail "SSH CA public keys"
  "$SRV" --data-dir "$D" status > "$W/status-ssh.txt"
  contains "SSH user CA: *ssh-ed25519 $UFP (file ssh_user_ca.key, sealed)" < "$W/status-ssh.txt" && contains "SSH host CA: *ssh-ed25519 $HFP" < "$W/status-ssh.txt" \
    && ok "status shows the SSH CA fingerprints" || fail "status shows the SSH CA fingerprints"
  head -1 "$D/ssh_user_ca.key" | contains '^-----BEGIN NOTARIO SEALED KEY-----$' && [ "$(stat -c %a "$D/ssh_user_ca.key")" = 600 ] \
    && ok "SSH CA keys are sealed and private (0600)" || fail "SSH CA key file"
  "$SRV" --data-dir "$D" backup --out "$W/backup-ssh.tar.gz" >/dev/null
  tar -tzf "$W/backup-ssh.tar.gz" | contains -x ssh_user_ca.key && tar -tzf "$W/backup-ssh.tar.gz" | contains -x ssh_host_ca.key \
    && ok "backup includes the sealed SSH CA keys" || fail "backup includes the sealed SSH CA keys"
  if "$SRV" --data-dir "$D" ssh init >/dev/null 2>&1; then fail "ssh init replaced existing CAs"; else ok "ssh init refuses to replace existing CAs"; fi

  # An install from before 0.5: no SSH CAs until `ssh init`.
  D3="$W/data-nossh" N3HTTP=18100 N3HTTPS=18463
  "$SRV" --data-dir "$D3" init --no-ssh --hostname ca.lan --http-listen 127.0.0.1:$N3HTTP --https-listen 127.0.0.1:$N3HTTPS >/dev/null
  "$NOTARIO" root sign-intermediate --dir "$W/root" --csr "$D3/intermediate.csr" --out "$W/intermediate-nossh.crt" >/dev/null
  "$SRV" --data-dir "$D3" import-intermediate --cert "$W/intermediate-nossh.crt" --root "$W/root/root.crt" >/dev/null
  [ ! -e "$D3/ssh_user_ca.key" ] && "$SRV" --data-dir "$D3" status | contains 'SSH user CA: *not set up' \
    && ok "init --no-ssh: no SSH CAs, status says so" || fail "init --no-ssh"
  "$SRV" --data-dir "$D3" serve > "$W/server-nossh.log" 2>&1 &
  NPID=$!
  trap 'kill $SPID $NPID 2>/dev/null || true' EXIT
  for _ in $(seq 300); do curl -fsS "http://127.0.0.1:$N3HTTP/health" >/dev/null 2>&1 && break; sleep 0.2; done
  [ "$(curl -s -o "$W/nossh-404.txt" -w '%{http_code}' "http://127.0.0.1:$N3HTTP/ssh/user_ca.pub")" = 404 ] && contains 'ssh init' < "$W/nossh-404.txt" \
    && ok "without SSH CAs the server starts and /ssh/user_ca.pub is 404 with a hint" || fail "server without SSH CAs"
  kill $NPID; wait $NPID 2>/dev/null || true
  printf '# operator comment that must survive\n' >> "$D3/config.toml"
  "$SRV" --data-dir "$D3" ssh init --only user | contains 'SSH user CA: *ssh-ed25519 SHA256:' && [ ! -e "$D3/ssh_host_ca.key" ] \
    && ok "ssh init --only user creates just the user CA" || fail "ssh init --only user"
  if "$SRV" --data-dir "$D3" ssh init --only user >/dev/null 2>&1; then fail "ssh init --only user ran twice"; else ok "ssh init --only user refuses a second run"; fi
  "$SRV" --data-dir "$D3" ssh init --key-type ecdsa-p384 > "$W/ssh-init.txt"
  contains 'SSH host CA: *ecdsa-sha2-nistp384' < "$W/ssh-init.txt" && ! contains 'SSH user CA' < "$W/ssh-init.txt" && contains 'operator comment that must survive' < "$D3/config.toml" \
    && ok "ssh init creates only the missing host CA (ECDSA P-384), config.toml untouched" || fail "ssh init for the missing CA"
  "$SRV" --data-dir "$D3" serve > "$W/server-nossh.log" 2>&1 &
  NPID=$!
  for _ in $(seq 300); do curl -fsS "http://127.0.0.1:$N3HTTP/health" >/dev/null 2>&1 && break; sleep 0.2; done
  curl -fsS "http://127.0.0.1:$N3HTTP/ssh/host_ca.pub" > "$W/nossh-host.pub"
  N3FP=$(ssh-keygen -l -f "$W/nossh-host.pub" | awk '{print $2}')
  "$SRV" --data-dir "$D3" status | contains "SSH host CA: *ecdsa-sha2-nistp384 $N3FP" \
    && ok "after a restart the new CA is served and matches status" || fail "new SSH CA after restart"
  kill $NPID; wait $NPID 2>/dev/null || true
  # The two sealed files are bound to their role: swapping them must not load.
  mv "$D3/ssh_user_ca.key" "$W/u.key"; cp "$D3/ssh_host_ca.key" "$D3/ssh_user_ca.key"
  if "$SRV" --data-dir "$D3" status >/dev/null 2>&1; then fail "the host CA file was accepted as the user CA"; else ok "a sealed SSH key only opens in its own role"; fi
  mv "$W/u.key" "$D3/ssh_user_ca.key"
else
  echo "SKIP SSH checks (no ssh-keygen)"
fi

# 12. command-line login approved in the browser (device flow)
# Section 9 left HTTPS expecting a PROXY header; back to plain HTTPS.
sed -i 's/^https_proxy_protocol = true$/https_proxy_protocol = false/' "$D/config.toml"
restart_server
# Start `notario login --web` in the background with its own config dir ($1); sets DLPID and UC.
devlogin() {
  XDG_CONFIG_HOME="$1" "$NOTARIO" login --web --server "https://127.0.0.1:$HTTPS" --fingerprint "$FP" "${@:2}" > "$1.out" 2>&1 &
  DLPID=$!
  for _ in $(seq 100); do grep -q 'expires in' "$1.out" 2>/dev/null && break; sleep 0.1; done
  UC=$(grep -o 'shows the code [B-Z]\{4\}-[B-Z]\{4\}' "$1.out" | awk '{print $4}')
}
# Approve (or deny: $3) the code $2 in the browser session $1.
approve() {
  local x; x=$(csrf "$1")
  "${C[@]}" -b "$1" --data-urlencode "csrf=$x" --data-urlencode "code=$2" "$U/device/${3:-approve}"
}
clitoken() { sed -n 's/^token = "\(.*\)"$/\1/p' "$1/notario/config.toml"; }
DA="$W/alice-dev.cookies" DB="$W/bob-dev.cookies"
pwlogin "$DA" alice alice-password-123 >/dev/null
pwlogin "$DB" bob bob-password-1234 >/dev/null
devlogin "$W/cli-alice"
[ -n "$UC" ] && contains "/device?code=$UC" < "$W/cli-alice.out" && ok "device: login --web prints the approval URL and the code" || fail "device: CLI output $(cat "$W/cli-alice.out")"
[ "$(code "$U/device?code=$UC")" = 303 ] && ok "device: /device needs a web login" || fail "device: anonymous /device"
"${C[@]}" -b "$DA" "$U/device?code=$UC" | contains "value=\"$UC\"" && ok "device: the code from the link is filled in" || fail "device: prefilled code"
LOWER=$(echo "$UC" | tr 'A-Z-' 'a-z ')
"${C[@]}" -b "$DA" --data-urlencode "csrf=$(csrf "$DA")" --data-urlencode "code=$LOWER" "$U/device" > "$W/device-confirm.html"
contains "id=\"device-code\">$UC<" < "$W/device-confirm.html" && contains '<code>127.0.0.1</code>' < "$W/device-confirm.html" && contains '12 hours' < "$W/device-confirm.html" \
  && ok "device: the confirm page shows the code, address and lifetime (code typed in lower case)" || fail "device: confirm page"
approve "$DA" "$UC" | contains 'Approved' && ok "device: approved in the browser" || fail "device: approve"
wait $DLPID && contains 'Logged in to .* as alice until' < "$W/cli-alice.out" && ok "device: the CLI gets its session" || fail "device: CLI login $(cat "$W/cli-alice.out")"
ATOK=$(clitoken "$W/cli-alice")
[[ "$ATOK" == notario_cli_* ]] && [ "$(stat -c %a "$W/cli-alice/notario/config.toml")" = 600 ] && ok "device: session token saved with mode 600" || fail "device: saved token"
XDG_CONFIG_HOME="$W/cli-alice" "$NOTARIO" whoami | contains 'alice (command-line session)' && XDG_CONFIG_HOME="$W/cli-alice" "$NOTARIO" whoami | contains 'admin in payments' \
  && ok "device: whoami shows the user and their teams" || fail "device: whoami"
XDG_CONFIG_HOME="$W/cli-alice" "$NOTARIO" issue dev.payments.lan --out "$W/out/dev" >/dev/null && ok "device: the session issues inside the user's team" || fail "device: issue"
DEVSERIAL=$(XDG_CONFIG_HOME="$W/cli-alice" "$NOTARIO" list -q dev.payments.lan --json | jq -r '.[0].serial')
"${C[@]}" "${AUTH[@]}" "$U/api/v1/certificates/$DEVSERIAL" | jq -e '.requested_by == "cli:alice"' >/dev/null \
  && "${C[@]}" "${AUTH[@]}" "$U/api/v1/audit?action=cert.issue&target=$DEVSERIAL" | jq -e '.[0].actor == "cli:alice"' >/dev/null \
  && ok "device: actions are recorded as cli:<user>" || fail "device: actor"
"${C[@]}" "${AUTH[@]}" "$U/api/v1/audit?limit=200" > "$W/audit-device.json"
jq -e 'any(.[]; .action=="device.approve" and .actor=="web:alice" and .target=="alice")
  and any(.[]; .action=="auth.login" and .actor=="cli:alice" and .detail.method=="device" and .detail.hours==12)' "$W/audit-device.json" >/dev/null \
  && ok "audit: device.approve and auth.login (method device)" || fail "audit: device events"
[ "$(code -H "Cookie: notario_session=$ATOK" "$U/")" = 303 ] && ok "device: the CLI token is not a web session" || fail "device: CLI token as cookie"
[ "$(code -H "Authorization: Bearer $(sed -n 's/.*notario_session\t//p' "$DA")" "$U/api/v1/token")" = 401 ] && ok "device: a web session cookie is not an API credential" || fail "device: cookie as bearer"
[ "$(code -b "$DA" --data-urlencode "csrf=$(csrf "$DA")" -d code=BBBB-BBBB "$U/device")" = 404 ] && contains 'No login is waiting' < "$W/last.json" \
  && ok "device: an unknown code is refused" || fail "device: unknown code"

# A viewer's session can do what a viewer can, no more.
devlogin "$W/cli-bob"
approve "$DB" "$UC" >/dev/null; wait $DLPID
if XDG_CONFIG_HOME="$W/cli-bob" "$NOTARIO" issue v.payments.lan --out "$W/out/v" > "$W/cli-bob-issue.txt" 2>&1; then fail "device: a viewer's session issued"; fi
contains '403' < "$W/cli-bob-issue.txt" && "${C[@]}" "${AUTH[@]}" "$U/api/v1/audit?action=access.denied" | jq -e 'any(.[]; .actor=="cli:bob")' >/dev/null \
  && ok "device: a viewer's session can't issue (403, audited)" || fail "device: viewer issue"
XDG_CONFIG_HOME="$W/cli-bob" "$NOTARIO" list --json | jq -e 'any(.[]; .common_name=="dev.payments.lan")' >/dev/null && ok "device: a viewer's session lists the team's certificates" || fail "device: viewer list"

# Deny, polling rules, lifetime cap.
devlogin "$W/cli-deny"
approve "$DA" "$UC" deny | contains 'Denied' && ok "device: denied in the browser" || fail "device: deny"
if wait $DLPID; then fail "device: the CLI logged in after a denial"; fi
contains 'denied in the browser' < "$W/cli-deny.out" && [ -z "$(clitoken "$W/cli-deny" 2>/dev/null)" ] && ok "device: the CLI reports the denial and saves nothing" || fail "device: CLI after deny"
jq -e 'any(.[]; .action=="device.deny")' <("${C[@]}" "${AUTH[@]}" "$U/api/v1/audit?action=device.deny") >/dev/null && ok "audit: device.deny" || fail "audit: device.deny"
"${C[@]}" -H 'Content-Type: application/json' -d '{"client":"curl","hours":1000}' "$U/api/v1/device" > "$W/device-start.json"
DC=$(jq -r .device_code "$W/device-start.json")
[ "$(jq -r .hours "$W/device-start.json")" = 12 ] && jq -e '.interval == 5 and .expires_in == 600' "$W/device-start.json" >/dev/null \
  && ok "device: the requested lifetime is capped by auth.cli_session_hours" || fail "device: start $(cat "$W/device-start.json")"
poll() { code -H 'Content-Type: application/json' -d "{\"device_code\":\"$1\"}" "$U/api/v1/device/token" >/dev/null; jq -r .error "$W/last.json"; }
[ "$(poll "$DC")" = authorization_pending ] && [ "$(poll "$DC")" = slow_down ] && [ "$(poll nonsense)" = expired_token ] \
  && ok "device: authorization_pending, slow_down and expired_token" || fail "device: poll errors"

# Ending sessions: logout, Settings, disabling the user, 2FA policy.
devlogin "$W/cli-alice2"
approve "$DA" "$UC" >/dev/null; wait $DLPID
A2TOK=$(clitoken "$W/cli-alice2")
XDG_CONFIG_HOME="$W/cli-alice2" "$NOTARIO" logout | contains 'Ended the command-line session' && [ -z "$(clitoken "$W/cli-alice2")" ] \
  && [ "$(code -H "Authorization: Bearer $A2TOK" "$U/api/v1/token")" = 401 ] && contains 'notario login --web' < "$W/last.json" \
  && ok "device: notario logout ends the session on the server" || fail "device: logout"
"${C[@]}" -b "$DA" "$U/settings" > "$W/settings-cli.html"
SID=$(grep -o 'settings/cli-sessions/[0-9]*/revoke' "$W/settings-cli.html" | head -1 | cut -d/ -f3)
[ "$(grep -c 'settings/cli-sessions/[0-9]*/revoke' "$W/settings-cli.html")" = 1 ] && contains '<code>127.0.0.1</code>' < "$W/settings-cli.html" \
  && ok "settings: lists the user's own command-line sessions" || fail "settings: CLI sessions"
"${C[@]}" -b "$DA" --data-urlencode "csrf=$(csrf "$DA")" "$U/settings/cli-sessions/$SID/revoke" | contains 'Command-line session ended' \
  && ! XDG_CONFIG_HOME="$W/cli-alice" "$NOTARIO" whoami > "$W/cli-revoked.txt" 2>&1 && contains 'expired or revoked' < "$W/cli-revoked.txt" \
  && ok "settings: ending a session locks the CLI out" || fail "settings: revoke $(cat "$W/cli-revoked.txt")"
[ "$(code -b "$DB" --data-urlencode "csrf=$(csrf "$DB")" "$U/settings/cli-sessions/$SID/revoke")" = 404 ] && ok "settings: another user's session can't be ended" || fail "settings: revoke other"
"$SRV" --data-dir "$D" user disable bob >/dev/null
! XDG_CONFIG_HOME="$W/cli-bob" "$NOTARIO" whoami >/dev/null 2>&1 && ok "device: disabling a user ends their command-line sessions" || fail "device: disabled user"
"$SRV" --data-dir "$D" user enable bob >/dev/null
printf '\n[auth]\nrequire_mfa_for_admins = true\n' >> "$D/config.toml"
restart_server
AJ2="$W/ada2.cookies"
pwlogin "$AJ2" ada ada-password-123 >/dev/null
devlogin "$W/cli-ada"
approve "$AJ2" "$UC" >/dev/null; wait $DLPID
XDG_CONFIG_HOME="$W/cli-ada" "$NOTARIO" whoami > "$W/cli-ada.txt"
contains 'need a second factor' < "$W/cli-ada.txt" && [ "$(code -H "Authorization: Bearer $(clitoken "$W/cli-ada")" "$U/api/v1/audit")" = 403 ] \
  && ok "device: a session approved from a password-only admin login gets no admin rights" || fail "device: require_mfa_for_admins $(cat "$W/cli-ada.txt")"
sed -i '/^\[auth\]$/,/^require_mfa_for_admins/d' "$D/config.toml"
restart_server

# 13. SSH certificates: issuance, the KRL, known_hosts, and a live sshd run as this user
if command -v ssh-keygen >/dev/null; then
  ME=$(id -un) K="$W/ssh"
  mkdir -p "$K"
  "$SRV" --data-dir "$D" team update payments --ssh-principals "deploy,$ME" | contains "SSH principals for operators and admins: deploy, $ME" \
    && "$SRV" --data-dir "$D" team list | contains "^payments .*ssh: deploy,$ME" && ok "team SSH principals set from the CLI" || fail "team ssh principals"
  pwlogin "$DB" bob bob-password-1234 >/dev/null
  devlogin "$W/cli-alice3"; approve "$DA" "$UC" >/dev/null; wait $DLPID
  devlogin "$W/cli-bob2"; approve "$DB" "$UC" >/dev/null; wait $DLPID
  AT=(-H "Authorization: Bearer $(clitoken "$W/cli-alice3")" -H 'Content-Type: application/json')
  BT=(-H "Authorization: Bearer $(clitoken "$W/cli-bob2")" -H 'Content-Type: application/json')
  ssh-keygen -q -t ed25519 -N '' -C alice -f "$K/alice"
  ssh-keygen -q -t ecdsa -N '' -C bob -f "$K/bob"
  ssh-keygen -q -t ed25519 -N '' -f "$K/h1"
  sshreq() { jq -n --rawfile k "$1" --argjson extra "${2:-null}" '{public_key:$k} + ($extra // {})'; }
  [ "$(sshreq "$K/alice.pub" | code "${AT[@]}" -d @- "$U/api/v1/ssh/user")" = 201 ] && ok "ssh: a team admin's session gets a user certificate" || fail "ssh user cert: $(cat "$W/last.json")"
  ASER=$(jq -r .serial "$W/last.json")
  jq -r .certificate "$W/last.json" > "$K/alice-cert.pub"
  jq -e --arg me "$ME" '.principals == ["alice","deploy",$me] and .kind == "user" and .status == "valid"
    and ((.valid_before|fromdate) - now | . > 15.9*3600 and . < 16.1*3600)' "$W/last.json" >/dev/null \
    && ok "ssh: principals are the user name plus the team's, valid 16 hours" || fail "ssh user cert json $(cat "$W/last.json")"
  ssh-keygen -L -f "$K/alice-cert.pub" > "$K/alice-L.txt"
  contains 'ssh-ed25519-cert-v01@openssh.com user certificate' < "$K/alice-L.txt" && contains "Serial: $ASER$" < "$K/alice-L.txt" \
    && contains "Key ID: \"notario:alice:$ASER\"" < "$K/alice-L.txt" && contains "Signing CA: ED25519 $UFP" < "$K/alice-L.txt" \
    && contains 'permit-pty' < "$K/alice-L.txt" && contains "^ *$ME$" < "$K/alice-L.txt" \
    && ok "ssh-keygen -L reads the user certificate (serial, key id, CA, principals, extensions)" || fail "ssh-keygen -L: $(cat "$K/alice-L.txt")"
  [ "$(sshreq "$K/bob.pub" | code "${BT[@]}" -d @- "$U/api/v1/ssh/user")" = 201 ] && jq -e '.principals == ["bob"] and .key_type == "ecdsa-sha2-nistp256"' "$W/last.json" >/dev/null \
    && ok "ssh: a viewer gets only their own user name" || fail "ssh viewer cert $(cat "$W/last.json")"
  BSER=$(jq -r .serial "$W/last.json")
  [ "$(sshreq "$K/bob.pub" '{"principals":["deploy"]}' | code "${BT[@]}" -d @- "$U/api/v1/ssh/user")" = 403 ] \
    && "${C[@]}" "${AUTH[@]}" "$U/api/v1/audit?action=access.denied&actor=cli:bob" | jq -e 'any(.[]; .detail.request == "ssh user certificate")' >/dev/null \
    && ok "ssh: a principal outside the user's set is refused (403, audited)" || fail "ssh: principal outside"
  [ "$(sshreq "$K/alice.pub" '{"hours":25}' | code "${AT[@]}" -d @- "$U/api/v1/ssh/user")" = 400 ] && ok "ssh: more than ssh.user_max_hours is refused" || fail "ssh hours"
  [ "$(jq -n '{public_key:"ssh-dss AAAA"}' | code "${AT[@]}" -d @- "$U/api/v1/ssh/user")" = 400 ] && ok "ssh: a bad public key is refused (400)" || fail "ssh bad key"
  [ "$(sshreq "$K/alice.pub" | code "${AUTH[@]}" -d @- "$U/api/v1/ssh/user")" = 403 ] && contains 'for people' < "$W/last.json" \
    && [ "$(sshreq "$K/h1.pub" '{"names":["h1.payments.lan"]}' | code "${AUTH[@]}" -d @- "$U/api/v1/ssh/host")" = 403 ] \
    && ok "ssh: a '*' token gets neither user nor host certificates" || fail "ssh: * token"
  HTOK=$("$SRV" --data-dir "$D" token web-hosts --team payments --scope ssh-host 2>/dev/null)
  HT=(-H "Authorization: Bearer $HTOK" -H 'Content-Type: application/json')
  [ "$(sshreq "$K/h1.pub" '{"names":["h1.payments.lan","H1.Payments.Lan."]}' | code "${HT[@]}" -d @- "$U/api/v1/ssh/host")" = 201 ] \
    && jq -e '.principals == ["h1.payments.lan"]' "$W/last.json" >/dev/null \
    && jq -r .certificate "$W/last.json" > "$K/h1-cert.pub" && ssh-keygen -L -f "$K/h1-cert.pub" | contains 'host certificate' \
    && ok "ssh: a team token with ssh-host gets a host certificate for the team's names" || fail "ssh host cert $(cat "$W/last.json")"
  HSER=$(jq -r .serial "$W/last.json")
  [ "$(sshreq "$K/h1.pub" '{"names":["nas.lan"]}' | code "${HT[@]}" -d @- "$U/api/v1/ssh/host")" = 403 ] && ok "ssh: host names outside the team are refused" || fail "ssh host outside"
  [ "$(sshreq "$K/h1.pub" '{"names":["h2.payments.lan"]}' | code "${AT[@]}" -d @- "$U/api/v1/ssh/host")" = 201 ] \
    && [ "$(sshreq "$K/h1.pub" '{"names":["h2.payments.lan"]}' | code "${BT[@]}" -d @- "$U/api/v1/ssh/host")" = 403 ] \
    && ok "ssh: team operators get host certificates, viewers don't" || fail "ssh host roles"
  curl -fsS "http://127.0.0.1:$HTTP/ssh/known_hosts" | contains "^@cert-authority .*\*\.lan.* ssh-ed25519 " && ok "ssh: /ssh/known_hosts has the @cert-authority line" || fail "known_hosts"
  curl -fsS "http://127.0.0.1:$HTTP/ssh/krl" -o "$K/krl" && ssh-keygen -Q -f "$K/krl" "$K/alice-cert.pub" >/dev/null && ok "ssh: /ssh/krl is a valid KRL" || fail "krl"
  [ "$(code "${AT[@]}" "$U/api/v1/ssh/certs")" = 200 ] && jq -e --arg a "$ASER" --arg b "$BSER" 'any(.[]; .serial==$a) and all(.[]; .serial != $b)' "$W/last.json" >/dev/null \
    && ok "ssh: people see their own user certificates, not others'" || fail "ssh list"
  [ "$(code "${AUTH[@]}" "$U/api/v1/ssh/certs")" = 200 ] && jq -e --arg h "$HSER" 'any(.[]; .serial==$h) and all(.[]; .kind=="host")' "$W/last.json" >/dev/null \
    && ok "ssh: tokens with read see host certificates only" || fail "ssh list token"
  [ "$(code "${AT[@]}" -X POST "$U/api/v1/ssh/certs/$BSER/revoke")" = 404 ] && ok "ssh: another user's certificate can't be revoked (404)" || fail "ssh revoke other"

  # A real sshd, run as this user on a high port: user certificate in, host certificate trusted.
  if [ -x /usr/sbin/sshd ]; then
    SD="$W/sshd" SPORT=18222
    mkdir -p "$SD"
    ssh-keygen -q -t ed25519 -N '' -f "$SD/host_key"
    LHTOK=$("$SRV" --data-dir "$D" token local-hosts --scope ssh-host 2>/dev/null)
    sshreq "$SD/host_key.pub" '{"names":["localhost"]}' | "${C[@]}" -H "Authorization: Bearer $LHTOK" -H 'Content-Type: application/json' -d @- "$U/api/v1/ssh/host" \
      | jq -r .certificate > "$SD/host_key-cert.pub"
    cp "$W/ssh_user_ca.pub" "$SD/user_ca.pub"
    curl -fsS "http://127.0.0.1:$HTTP/ssh/krl" -o "$SD/krl"
    echo "$ME" > "$SD/principals"
    cat > "$SD/sshd_config" <<EOF
Port $SPORT
ListenAddress 127.0.0.1
HostKey $SD/host_key
HostCertificate $SD/host_key-cert.pub
TrustedUserCAKeys $SD/user_ca.pub
RevokedKeys $SD/krl
AuthorizedPrincipalsFile $SD/principals
AuthorizedKeysFile none
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
StrictModes no
PidFile $SD/sshd.pid
EOF
    /usr/sbin/sshd -f "$SD/sshd_config" -D -e > "$SD/sshd.log" 2>&1 &
    SSHD=$!
    trap 'kill $SPID $SSHD 2>/dev/null || true' EXIT
    for _ in $(seq 50); do (echo > /dev/tcp/127.0.0.1/$SPORT) 2>/dev/null && break; sleep 0.1; done
    printf '@cert-authority localhost %s\n' "$(cut -d' ' -f1,2 "$W/ssh_host_ca.pub")" > "$SD/known_hosts"
    sshc() { ssh -F none -i "$K/alice" -o CertificateFile="$K/alice-cert.pub" -o IdentitiesOnly=yes -o UserKnownHostsFile="$SD/known_hosts" \
      -o GlobalKnownHostsFile=/dev/null -o StrictHostKeyChecking=yes -o BatchMode=yes -o ConnectTimeout=5 -p $SPORT "$ME@localhost" echo notario-ssh-ok 2>&1; }
    sshc | contains '^notario-ssh-ok$' && ok "live sshd: the user certificate logs in, and the client trusts the host certificate" || fail "live sshd login: $(sshc) $(tail -5 "$SD/sshd.log")"
    [ "$(code "${AT[@]}" -X POST "$U/api/v1/ssh/certs/$ASER/revoke")" = 200 ] && jq -e '.certificate.status == "revoked"' "$W/last.json" >/dev/null \
      && ok "ssh: the owner revokes their certificate" || fail "ssh revoke $(cat "$W/last.json")"
    [ "$(code "${AT[@]}" -X POST "$U/api/v1/ssh/certs/$ASER/revoke")" = 400 ] && ok "ssh: revoking twice is refused" || fail "ssh revoke twice"
    curl -fsS "http://127.0.0.1:$HTTP/ssh/krl" -o "$SD/krl"
    { ssh-keygen -Q -f "$SD/krl" "$K/alice-cert.pub" 2>&1 || true; } | contains 'REVOKED' && ok "ssh-keygen -Q: the new KRL revokes the certificate" || fail "krl after revoke"
    ! sshc | contains notario-ssh-ok && contains 'revoked by file' < "$SD/sshd.log" && ok "live sshd: refuses the certificate after revocation" || fail "live sshd after revoke"
    kill $SSHD; wait $SSHD 2>/dev/null || true
  else
    echo "SKIP live sshd checks (no /usr/sbin/sshd)"
  fi
  "${C[@]}" "${AUTH[@]}" "$U/api/v1/audit?limit=300" > "$W/audit-ssh.json"
  jq -e --arg a "ssh:$ASER" --arg h "ssh:$HSER" 'any(.[]; .action=="ssh.user.issue" and .actor=="cli:alice" and .target==$a)
    and any(.[]; .action=="ssh.host.issue" and .actor=="token:payments/web-hosts" and .target==$h)' "$W/audit-ssh.json" >/dev/null \
    && ok "audit: ssh.user.issue and ssh.host.issue" || fail "audit: ssh issue events"
  curl -fsS -H "Authorization: Bearer $(cat "$W/metrics-token")" "http://127.0.0.1:$MET/metrics" > "$W/metrics-ssh.txt"
  awk '/^notario_ssh_certificates_issued_total\{kind="user"\}/ {ok=$2>=2} END {exit !ok}' "$W/metrics-ssh.txt" && contains '^notario_ssh_krl_version [0-9]' < "$W/metrics-ssh.txt" \
    && ok "metrics: SSH issuance and the KRL" || fail "metrics: ssh $(grep ssh "$W/metrics-ssh.txt")"
else
  echo "SKIP SSH issuance checks (no ssh-keygen)"
fi

# 14. SSH in the web UI and the `notario ssh` commands
if command -v ssh-keygen >/dev/null; then
  "${C[@]}" -b "$DA" "$U/ssh" > "$W/ssh-page-alice.html"
  contains 'href="/ssh" class="active"' < "$W/ssh-page-alice.html" && contains "<code>alice</code>, <code>deploy</code>, <code>$ME</code>" < "$W/ssh-page-alice.html" \
    && contains 'action="/ssh/host"' < "$W/ssh-page-alice.html" && contains 'notario-ssh-user-ca@ca.lan' < "$W/ssh-page-alice.html" \
    && ok "web ssh: the page shows the login names, the host form and the CA keys" || fail "web ssh page"
  ssh-keygen -q -t ed25519 -N '' -C web -f "$K/web"
  "${C[@]}" -b "$DA" --data-urlencode "csrf=$(csrf "$DA")" --data-urlencode "public_key=$(cat "$K/web.pub")" \
    --data-urlencode "principal=deploy" -d hours=2 "$U/ssh/user" > "$W/ssh-web-issued.html"
  WSER=$(grep -o 'href="/ssh/certs/[0-9]*"' "$W/ssh-web-issued.html" | head -1 | grep -o '[0-9][0-9]*')
  "${C[@]}" -b "$DA" "$U/ssh/certs/$WSER/cert.pub" > "$K/web-cert.pub"
  ssh-keygen -L -f "$K/web-cert.pub" > "$K/web-L.txt"
  [ -n "$WSER" ] && contains 'SSH certificate issued' < "$W/ssh-web-issued.html" && contains "Serial: $WSER$" < "$K/web-L.txt" \
    && contains '^ *deploy$' < "$K/web-L.txt" && ! contains '^ *alice$' < "$K/web-L.txt" \
    && ok "web ssh: a pasted key gets a certificate for the ticked login names (ssh-keygen -L)" || fail "web ssh issue $(cat "$K/web-L.txt")"
  "${C[@]}" -b "$DA" "$U/ssh/certs/$WSER" | contains 'badge valid' && "${C[@]}" -b "$DA" "$U/ssh" | contains "href=\"/ssh/certs/$WSER\"" \
    && ok "web ssh: the certificate is listed and has a page" || fail "web ssh list/detail"
  "${C[@]}" -b "$DA" --data-urlencode "csrf=$(csrf "$DA")" -d 'public_key=ssh-dss AAAA' -d principal=alice "$U/ssh/user" | contains 'flash err' \
    && ok "web ssh: a bad key is refused with a message" || fail "web ssh bad key"
  "${C[@]}" -b "$DB" "$U/ssh" > "$W/ssh-page-bob.html"
  ! contains 'action="/ssh/host"' < "$W/ssh-page-bob.html" && ! contains "href=\"/ssh/certs/$WSER\"" < "$W/ssh-page-bob.html" \
    && [ "$(code -b "$DB" "$U/ssh/certs/$WSER")" = 404 ] && [ "$(code -b "$DB" "$U/ssh/certs/$WSER/cert.pub")" = 404 ] \
    && ok "web ssh: a viewer has no host form and can't see others' certificates (404)" || fail "web ssh viewer"
  "${C[@]}" -b "$DB" --data-urlencode "csrf=$(csrf "$DB")" --data-urlencode "host_key=$(cat "$K/h1.pub")" -d names=h9.payments.lan "$U/ssh/host" \
    | contains "permission" && ok "web ssh: a viewer's host certificate request is refused" || fail "web ssh viewer host"
  [ "$(code -b "$DA" --data-urlencode "csrf=$(csrf "$DA")" "$U/ssh/certs/$WSER/revoke")" = 303 ] && "${C[@]}" -b "$DA" "$U/ssh/certs/$WSER?revoked=1" | contains 'badge revoked' \
    && curl -fsS "http://127.0.0.1:$HTTP/ssh/krl" -o "$K/krl2" && { ssh-keygen -Q -f "$K/krl2" "$K/web-cert.pub" 2>&1 || true; } | contains REVOKED \
    && ok "web ssh: revoked from the page, and the KRL lists it" || fail "web ssh revoke"

  # The CLI, with alice's session from section 13 and a fresh home directory.
  SH="$W/home-ssh"
  mkdir -p "$SH"
  nssh() { HOME="$SH" XDG_CONFIG_HOME="$W/cli-alice3" "$NOTARIO" ssh "$@"; }
  nssh login > "$W/ssh-login.txt"
  ssh-keygen -L -f "$SH/.ssh/notario_ed25519-cert.pub" > "$K/cli-L.txt"
  [ "$(stat -c %a "$SH/.ssh/notario_ed25519")" = 600 ] && contains '^ *alice$' < "$K/cli-L.txt" && contains "^ *$ME$" < "$K/cli-L.txt" \
    && contains 'log in as: alice, deploy' < "$W/ssh-login.txt" \
    && ok "notario ssh login: creates the key and writes the certificate next to it" || fail "notario ssh login $(cat "$W/ssh-login.txt")"
  nssh login --principal deploy --hours 2 >/dev/null
  ssh-keygen -L -f "$SH/.ssh/notario_ed25519-cert.pub" > "$K/cli-L2.txt"
  contains '^ *deploy$' < "$K/cli-L2.txt" && ! contains '^ *alice$' < "$K/cli-L2.txt" && ok "notario ssh login --principal narrows the certificate" || fail "ssh login --principal"
  eval "$(ssh-agent -s)" >/dev/null
  nssh login --agent > "$W/ssh-agent.txt"
  ssh-add -L | contains 'ssh-ed25519-cert-v01@openssh.com' && contains 'loaded into ssh-agent' < "$W/ssh-agent.txt" \
    && ok "notario ssh login --agent loads the key and certificate into ssh-agent" || fail "ssh login --agent"
  ssh-agent -k >/dev/null 2>&1 || true
  unset SSH_AUTH_SOCK SSH_AGENT_PID
  nssh list --json > "$W/ssh-list.json"
  LSER=$(jq -r '[.[] | select(.status=="valid")][0].serial' "$W/ssh-list.json")
  jq -e 'length >= 3 and all(.[]; .kind=="user")' "$W/ssh-list.json" >/dev/null && nssh list | contains "^$LSER " \
    && ok "notario ssh list shows your certificates" || fail "notario ssh list"
  nssh revoke "$LSER" | contains "Revoked SSH certificate $LSER" && nssh list --json | jq -e --arg s "$LSER" 'any(.[]; .serial==$s and .status=="revoked")' >/dev/null \
    && ok "notario ssh revoke" || fail "notario ssh revoke"
  cp "$W/home/.config/notario/config.toml" "$W/api-config.before"
  if HOME="$W/home-ssh2" XDG_CONFIG_HOME="$W/home/.config" "$NOTARIO" ssh login > "$W/ssh-api.txt" 2>&1; then fail "notario ssh login worked with an API token"; fi
  contains 'personal session' < "$W/ssh-api.txt" && cmp -s "$W/api-config.before" "$W/home/.config/notario/config.toml" \
    && ok "notario ssh login refuses an API token and leaves the config alone" || fail "ssh login with API token $(cat "$W/ssh-api.txt")"
fi

# 15. SSH host certificates from the CLI, and the installer's --ssh-server/--ssh-host-token/--ssh-client
if command -v ssh-keygen >/dev/null; then
  NH() { NOTARIO_URL="https://127.0.0.1:$HTTPS" NOTARIO_CA_FILE="$W/root/root.crt" HOME="$W/nohome" XDG_CONFIG_HOME="$W/nohome" \
    "$NOTARIO" ssh host-cert "$@" 2>&1; }
  ssh-keygen -q -t ed25519 -N '' -f "$K/h5"
  (umask 077; printf '%s\n' "$HTOK" > "$K/htok")
  NH --key "$K/h5.pub" --name h5.payments.lan --token-file "$K/htok" > "$W/hc1.txt"
  ssh-keygen -L -f "$K/h5-cert.pub" > "$K/h5-L.txt"
  contains 'issued serial' < "$W/hc1.txt" && contains 'host certificate' < "$K/h5-L.txt" && contains '^ *h5.payments.lan$' < "$K/h5-L.txt" \
    && ok "notario ssh host-cert: a token with ssh-host certifies a host key (NOTARIO_CA_FILE, --token-file)" || fail "ssh host-cert $(cat "$W/hc1.txt")"
  H5SUM=$(cksum < "$K/h5-cert.pub")
  NH --key "$K/h5" --renew --token-file "$K/htok" | contains 'still valid until' && [ "$(cksum < "$K/h5-cert.pub")" = "$H5SUM" ] \
    && NOTARIO_TOKEN_FILE="$K/htok" NH --key "$K/h5.pub" --renew | contains 'still valid until' \
    && ok "notario ssh host-cert --renew keeps a fresh certificate (names taken from it)" || fail "host-cert --renew keep"
  NH --key "$K/h5.pub" --renew --name h6.payments.lan --token-file "$K/htok" | contains 'renewing (the names changed)' \
    && ssh-keygen -L -f "$K/h5-cert.pub" | contains '^ *h6.payments.lan$' && ok "notario ssh host-cert --renew re-issues when the names change" || fail "host-cert --renew names"
  XDG_CONFIG_HOME="$W/cli-alice3" "$NOTARIO" ssh host-cert --key "$K/h5.pub" --name h7.payments.lan 2>&1 | contains 'issued serial' \
    && ! XDG_CONFIG_HOME="$W/cli-bob2" "$NOTARIO" ssh host-cert --key "$K/h5.pub" --name h7.payments.lan >/dev/null 2>&1 \
    && ok "notario ssh host-cert: a team admin's session works, a viewer's is refused" || fail "host-cert sessions"
  curl -fsS "http://127.0.0.1:$HTTP/install/linux.sh" | contains "^SSH_HOST_FP=\"$HFP\"" \
    && curl -fsS "http://127.0.0.1:$HTTP/install/windows.ps1" | contains "^\$SshHostFp = '$HFP'" \
    && ok "installers pin the SSH host CA fingerprint" || fail "installers: SSH fingerprints"
  if docker image inspect mcr.microsoft.com/powershell:lts-debian-12 >/dev/null 2>&1; then
    curl -fsS "http://127.0.0.1:$HTTP/install/windows.ps1" -o "$W/windows.ps1"
    docker run --rm -v "$W/windows.ps1:/w.ps1:ro" mcr.microsoft.com/powershell:lts-debian-12 pwsh -NoProfile -Command \
      '$t=$null;$e=$null;[void][System.Management.Automation.Language.Parser]::ParseFile("/w.ps1",[ref]$t,[ref]$e); exit $e.Count' \
      && ok "windows.ps1 parses (pwsh)" || fail "windows.ps1 parse errors"
  else
    echo "SKIP windows.ps1 parse (no mcr.microsoft.com/powershell image)"
  fi

  if command -v docker >/dev/null && docker image inspect ubuntu:26.04 >/dev/null 2>&1; then
    CT="notario-e2e-ssh-$$" SP15=18224
    trap 'kill $SPID 2>/dev/null; docker rm -f "$CT" >/dev/null 2>&1 || true' EXIT
    docker run -d --name "$CT" --network host --add-host ca.lan:127.0.0.1 -v "$W/linux.sh:/linux.sh:ro" ubuntu:26.04 sleep infinity >/dev/null
    dx() { docker exec "$CT" sh -c "$1"; }
    dx 'export DEBIAN_FRONTEND=noninteractive; apt-get -qq update >/dev/null && apt-get -qq install -y openssh-server curl ca-certificates >/dev/null 2>&1
      mkdir -p /run/sshd && useradd -m deploy && usermod -p "*" deploy
      sed -i "s/^session\s*required\s*pam_loginuid.so/session optional pam_loginuid.so/" /etc/pam.d/sshd'
    curl -fsS "http://127.0.0.1:$HTTP/install/linux.sh" -o "$W/linux.sh"
    dx "sh /linux.sh --ssh-server --ssh-client --ssh-host-token $HTOK --ssh-host-names h3.payments.lan" > "$W/ssh-install.txt" 2>&1 \
      || fail "linux.sh --ssh-server --ssh-client --ssh-host-token: $(tail -5 "$W/ssh-install.txt")"
    dx 'sh /linux.sh --ssh-client' >/dev/null 2>&1
    dx 'test -s /etc/ssh/notario.krl && test -s /etc/ssh/notario_user_ca.pub && sshd -t
      grep -qx "TrustedUserCAKeys /etc/ssh/notario_user_ca.pub" /etc/ssh/sshd_config.d/50-notario-users.conf
      grep -qx "HostCertificate /etc/ssh/ssh_host_ed25519_key-cert.pub" /etc/ssh/sshd_config.d/50-notario-host.conf
      sshd -T | grep -qix "revokedkeys /etc/ssh/notario.krl"
      [ "$(stat -c %a /etc/notario/host-token)" = 600 ] && [ "$(grep -c "^# BEGIN notario$" /etc/ssh/ssh_known_hosts)" = 1 ]' \
      && { contains 'no systemd and no cron' < "$W/ssh-install.txt" || dx 'test -f /etc/cron.d/notario-krl && test -f /etc/cron.d/notario-host-cert'; } \
      && ok "linux.sh: sshd drop-ins pass sshd -t, the KRL is in place, one known_hosts block, token file 0600, jobs scheduled (or a warning)" || fail "linux.sh ssh files $(tail -5 "$W/ssh-install.txt")"
    dx 'ssh-keygen -L -f /etc/ssh/ssh_host_ed25519_key-cert.pub' | contains '^ *h3.payments.lan$' \
      && ok "linux.sh --ssh-host-token: host certificates for the given names" || fail "linux.sh host cert"
    docker cp "$CT:/etc/ssh/ssh_known_hosts" "$K/ct_known_hosts"
    dx "/usr/sbin/sshd -p $SP15 -o ListenAddress=127.0.0.1"
    for _ in $(seq 50); do (echo > /dev/tcp/127.0.0.1/$SP15) 2>/dev/null && break; sleep 0.1; done
    nssh login --principal deploy > "$W/ssh15-login.txt"
    S15=$(sed -n 's/^SSH certificate \([0-9]*\) written.*/\1/p' "$W/ssh15-login.txt")
    sshct() { ssh -F none -i "$SH/.ssh/notario_ed25519" -o IdentitiesOnly=yes -o UserKnownHostsFile="$K/ct_known_hosts" -o GlobalKnownHostsFile=/dev/null \
      -o HostKeyAlias=h3.payments.lan -o StrictHostKeyChecking=yes -o BatchMode=yes -o ConnectTimeout=5 -p $SP15 deploy@127.0.0.1 echo notario-ct-ok 2>&1; }
    sshct | contains '^notario-ct-ok$' \
      && ok "installed sshd: a user certificate logs in as its principal; the client trusts the host certificate via the installed known_hosts" \
      || fail "ssh into the installed sshd: $(sshct)"
    nssh revoke "$S15" >/dev/null && dx /usr/local/lib/notario/refresh-krl && ! sshct | contains notario-ct-ok \
      && ok "installed sshd: refresh-krl picks up a revocation, and the certificate is refused" || fail "refresh-krl after revoke"
    KSUM=$(dx 'cksum < /etc/ssh/notario.krl')
    ! dx 'NOTARIO_KRL_URL=https://ca.lan:1/ssh/krl /usr/local/lib/notario/refresh-krl' >/dev/null 2>&1 \
      && ! dx "NOTARIO_KRL_URL=https://ca.lan:$HTTPS/health /usr/local/lib/notario/refresh-krl" >/dev/null 2>&1 \
      && [ "$(dx 'cksum < /etc/ssh/notario.krl')" = "$KSUM" ] \
      && ok "refresh-krl keeps the old KRL when the download fails or is not a KRL" || fail "refresh-krl failure handling"
    PID1=$(dx 'cat /run/sshd.pid')
    dx 'rm /etc/ssh/ssh_host_ed25519_key-cert.pub; /usr/local/lib/notario/renew-host-cert' > "$W/ssh-renew.txt" 2>&1
    contains 'renewing (no certificate yet)' < "$W/ssh-renew.txt" && contains 'still valid' < "$W/ssh-renew.txt" \
      && dx 'ssh-keygen -L -f /etc/ssh/ssh_host_ed25519_key-cert.pub' | contains '^ *h3.payments.lan$' && sleep 1 \
      && [ "$(dx 'cat /run/sshd.pid')" = "$PID1" ] && nssh login --principal deploy >/dev/null && sshct | contains '^notario-ct-ok$' \
      && ok "renew-host-cert replaces a missing certificate, reloads sshd, and logins still work" || fail "renew-host-cert $(cat "$W/ssh-renew.txt")"
    dx 'sh /linux.sh --uninstall --ssh-server --ssh-client' > "$W/ssh-uninstall.txt" 2>&1
    dx 'sshd -t && ! ls /etc/ssh/sshd_config.d/50-notario-* 2>/dev/null && test ! -e /etc/ssh/notario.krl && test ! -e /etc/notario \
      && test ! -e /usr/local/lib/notario && test ! -e /etc/cron.d/notario-krl && ! grep -q "BEGIN notario" /etc/ssh/ssh_known_hosts' \
      && ok "linux.sh --uninstall --ssh-server --ssh-client removes the sshd and known_hosts pieces (sshd -t still passes)" \
      || fail "linux.sh ssh uninstall $(cat "$W/ssh-uninstall.txt")"
    docker rm -f "$CT" >/dev/null
  else
    echo "SKIP SSH installer container test (needs docker and ubuntu:26.04)"
  fi
fi

# 16. RFC 3161 timestamp authority: tsa init, POST /tsa on HTTP and HTTPS, openssl ts -verify
TQ() { openssl ts -query "$@" 2>/dev/null; }
tsa_post() { curl -sS -H 'Content-Type: application/timestamp-query' --data-binary @"$2" "$1/tsa" -o "$3" -w '%{http_code}'; }
TH="http://127.0.0.1:$HTTP"
echo "the build artefact to timestamp" > "$W/tsa.data"
TQ -data "$W/tsa.data" -sha256 -cert -out "$W/tsa1.tsq"
[ "$(tsa_post "$TH" "$W/tsa1.tsq" /dev/null)" = 503 ] && [ "$(curl -s -o /dev/null -w '%{http_code}' "$TH/ca/tsa.crt")" = 404 ] \
  && ok "/tsa answers 503 until tsa init has run" || fail "/tsa before tsa init"
"$SRV" --data-dir "$D" tsa init > "$W/tsa-init.txt"
[ -e "$D/tsa.key" ] && grep -q 'NOTARIO SEALED KEY' "$D/tsa.key" && contains 'Restart the server' < "$W/tsa-init.txt" \
  && ok "tsa init: a sealed key file and a certificate" || fail "tsa init $(cat "$W/tsa-init.txt")"
openssl x509 -in "$D/tsa.crt" -noout -text > "$W/tsa-crt.txt"
contains -A1 'X509v3 Extended Key Usage: critical' < "$W/tsa-crt.txt" && grep -A1 'Extended Key Usage' "$W/tsa-crt.txt" | contains -x ' *Time Stamping' \
  && contains 'Public-Key: (3072 bit)' < "$W/tsa-crt.txt" && contains -A1 'Key Usage: critical' < "$W/tsa-crt.txt" \
  && openssl verify -CAfile "$W/root/root.crt" -untrusted "$W/intermediate.crt" -purpose timestampsign "$D/tsa.crt" >/dev/null \
  && ok "TSA certificate: RSA-3072, critical EKU timeStamping only, verifies for the timestampsign purpose" || fail "TSA certificate $(cat "$W/tsa-crt.txt")"
"$SRV" --data-dir "$D" tsa init > "$W/tsa-init2.txt" 2>&1 && fail "a second tsa init without --replace was accepted" || true
contains 'already set up' < "$W/tsa-init2.txt" && ok "a second tsa init without --replace is refused" || fail "tsa init twice $(cat "$W/tsa-init2.txt")"
"$SRV" --data-dir "$D" status | contains '^TSA: .*Timestamp Authority.*policy 1.3.6.1.4.1.32473.1, key file tsa.key, sealed' \
  && ok "status shows the TSA" || fail "status TSA line"

tsa_restart() {
  kill $SPID; wait $SPID 2>/dev/null || true
  "$SRV" --data-dir "$D" serve >> "$W/server.log" 2>&1 &
  SPID=$!
  trap 'kill $SPID 2>/dev/null || true' EXIT
  for _ in $(seq 300); do curl -fsS "$TH/health" >/dev/null 2>&1 && break; sleep 0.2; done
}
tsa_restart
curl -fsS "$TH/ca/tsa.crt" | cmp - "$D/tsa.crt" && ok "/ca/tsa.crt serves the TSA certificate" || fail "/ca/tsa.crt"
curl -fsS "$TH/docs/code-signing" | contains "/tr http://ca.lan:$HTTP/tsa /td SHA256" && ok "the code-signing docs page uses this server's TSA" || fail "docs code-signing TSA URL"

# SHA-256 with certReq over HTTP: the token carries the TSA certificate and the intermediate.
[ "$(tsa_post "$TH" "$W/tsa1.tsq" "$W/tsa1.tsr")" = 200 ] \
  && openssl ts -verify -data "$W/tsa.data" -in "$W/tsa1.tsr" -CAfile "$W/root/root.crt" 2>/dev/null | contains 'Verification: OK' \
  && ok "openssl ts -query | curl http /tsa | openssl ts -verify (SHA-256, certReq, chain in the token)" || fail "timestamp over HTTP"
openssl ts -reply -in "$W/tsa1.tsr" -text 2>/dev/null > "$W/tsa1.txt"
contains 'Status: Granted' < "$W/tsa1.txt" && contains 'Policy OID: 1.3.6.1.4.1.32473.1' < "$W/tsa1.txt" \
  && contains 'Accuracy: 0x01 seconds' < "$W/tsa1.txt" && contains -i 'Nonce: 0x' < "$W/tsa1.txt" \
  && ok "the token: granted, policy, 1 s accuracy, nonce echoed" || fail "token fields $(cat "$W/tsa1.txt")"
# SHA-384 without certReq over HTTPS: the verifier brings the TSA certificate.
TQ -data "$W/tsa.data" -sha384 -out "$W/tsa2.tsq"
"${C[@]}" -H 'Content-Type: application/timestamp-query' --data-binary @"$W/tsa2.tsq" "$U/tsa" -o "$W/tsa2.tsr"
cat "$D/tsa.crt" "$W/intermediate.crt" > "$W/tsa-chain.pem"
openssl ts -verify -data "$W/tsa.data" -in "$W/tsa2.tsr" -CAfile "$W/root/root.crt" -untrusted "$W/tsa-chain.pem" 2>/dev/null | contains 'Verification: OK' \
  && ! openssl ts -verify -data "$W/tsa.data" -in "$W/tsa2.tsr" -CAfile "$W/root/root.crt" >/dev/null 2>&1 \
  && ok "over HTTPS, SHA-384 without certReq: no certificates in the token, verifies with them supplied" || fail "timestamp over HTTPS"
# SHA-512, checked against the request (imprint and nonce), and against other data.
TQ -data "$W/tsa.data" -sha512 -cert -out "$W/tsa3.tsq"
tsa_post "$TH" "$W/tsa3.tsq" "$W/tsa3.tsr" >/dev/null
echo "something else" > "$W/tsa.other"
openssl ts -verify -queryfile "$W/tsa3.tsq" -in "$W/tsa3.tsr" -CAfile "$W/root/root.crt" 2>/dev/null | contains 'Verification: OK' \
  && ! openssl ts -verify -data "$W/tsa.other" -in "$W/tsa3.tsr" -CAfile "$W/root/root.crt" >/dev/null 2>&1 \
  && ok "SHA-512: verifies against its request, not against other data" || fail "SHA-512 timestamp"

# Refusals: a 200 with a rejection inside (RFC 3161), or an HTTP error for transport problems.
tsa_reject() {  # name, request file, expected failure text
  tsa_post "$TH" "$2" "$W/tsa-rej.tsr" >/dev/null
  openssl ts -reply -in "$W/tsa-rej.tsr" -text 2>/dev/null | contains 'Status: Rejected' \
    && openssl ts -reply -in "$W/tsa-rej.tsr" -text 2>/dev/null | contains -i "$3" \
    && ok "refused: $1" || fail "refusal $1: $(openssl ts -reply -in "$W/tsa-rej.tsr" -text 2>&1)"
}
TQ -data "$W/tsa.data" -sha1 -out "$W/tsa-sha1.tsq"
tsa_reject "a SHA-1 imprint (badAlg)" "$W/tsa-sha1.tsq" 'unrecognized or unsupported Algorithm'
TQ -data "$W/tsa.data" -sha256 -tspolicy 1.2.3.4 -out "$W/tsa-pol.tsq"
tsa_reject "another policy (unacceptedPolicy)" "$W/tsa-pol.tsq" 'requested TSA policy is not supported'
printf 'not a request' > "$W/tsa-junk.tsq"
tsa_reject "a body that is not a TimeStampReq (badDataFormat)" "$W/tsa-junk.tsq" 'wrong format'
TQ -data "$W/tsa.data" -sha256 -tspolicy 1.3.6.1.4.1.32473.1 -out "$W/tsa-ownpol.tsq"
tsa_post "$TH" "$W/tsa-ownpol.tsq" "$W/tsa-ownpol.tsr" >/dev/null
openssl ts -reply -in "$W/tsa-ownpol.tsr" -text 2>/dev/null | contains 'Status: Granted' && ok "a request naming this TSA's policy is granted" || fail "own policy"
[ "$(curl -s -o /dev/null -w '%{http_code}' --data-binary @"$W/tsa1.tsq" -H 'Content-Type: application/octet-stream' "$TH/tsa")" = 415 ] \
  && ok "/tsa refuses other content types (415)" || fail "/tsa content type"
head -c 5000 /dev/zero > "$W/tsa-big.tsq"
[ "$(tsa_post "$TH" "$W/tsa-big.tsq" /dev/null)" = 413 ] && ok "/tsa refuses bodies over 4 KiB (413)" || fail "/tsa size limit"
curl -fsS -H "Authorization: Bearer e2e-metrics-token" "http://127.0.0.1:$MET/metrics" > "$W/tsa-metrics.txt"
contains 'notario_timestamps_total{outcome="granted"} 4' < "$W/tsa-metrics.txt" && contains 'notario_timestamps_total{outcome="badAlg"} 1' < "$W/tsa-metrics.txt" \
  && ok "metrics count timestamps by outcome" || fail "timestamp metrics $(grep timestamps "$W/tsa-metrics.txt")"

# The TSA certificate is in the inventory, and nobody can request another one.
TSERIAL=$(openssl x509 -in "$D/tsa.crt" -noout -serial | cut -d= -f2 | tr 'A-F' 'a-f')
"${C[@]}" "${AUTH[@]}" "$U/api/v1/certificates/$TSERIAL" | jq -e '.profile == "timestamping"' >/dev/null \
  && ok "the TSA certificate is in the inventory (profile timestamping)" || fail "TSA certificate in the inventory"
[ "$(curl -s -o "$W/tsa-api.json" -w '%{http_code}' --cacert "$W/root/root.crt" --resolve "ca.lan:$HTTPS:127.0.0.1" "${AUTH[@]}" \
    -d '{"common_name":"rogue tsa","profile":"timestamping","days":30}' "$U/api/v1/certificates")" != 200 ] \
  && contains 'tsa init' < "$W/tsa-api.json" && ok "the API refuses the timestamping profile" || fail "API timestamping profile $(cat "$W/tsa-api.json")"
"$SRV" --data-dir "$D" backup --out "$W/tsa-backup.tar.gz" >/dev/null
tar -tzf "$W/tsa-backup.tar.gz" | contains -x 'tsa.key' && tar -tzf "$W/tsa-backup.tar.gz" | contains -x 'tsa.crt' \
  && ok "backup includes tsa.key and tsa.crt" || fail "backup TSA files"

# Rotation: a new key and certificate; old timestamps still verify (the old certificate is not revoked).
"$SRV" --data-dir "$D" tsa init --replace --key-type ecdsa-p256 > "$W/tsa-replace.txt"
[ -e "$D/tsa.key.old-$TSERIAL" ] && [ -e "$D/tsa.crt.old-$TSERIAL" ] && contains "Replaced the TSA certificate $TSERIAL" < "$W/tsa-replace.txt" \
  && ok "tsa init --replace keeps the old files as *.old-<serial>" || fail "tsa replace $(cat "$W/tsa-replace.txt")"
tsa_restart
TQ -data "$W/tsa.data" -sha256 -cert -out "$W/tsa4.tsq"
tsa_post "$TH" "$W/tsa4.tsq" "$W/tsa4.tsr" >/dev/null
openssl ts -verify -data "$W/tsa.data" -in "$W/tsa4.tsr" -CAfile "$W/root/root.crt" 2>/dev/null | contains 'Verification: OK' \
  && openssl ts -reply -in "$W/tsa4.tsr" -token_out 2>/dev/null | openssl pkcs7 -inform DER -print 2>/dev/null | contains 'ecdsa-with-SHA256' \
  && openssl ts -verify -data "$W/tsa.data" -in "$W/tsa1.tsr" -CAfile "$W/root/root.crt" 2>/dev/null | contains 'Verification: OK' \
  && ok "after --replace: new ECDSA timestamps verify, and so does the one from the old key" || fail "timestamps after replace"
[ "$("${C[@]}" "${AUTH[@]}" "$U/api/v1/audit?action=tsa.create" | jq '[.[] | select(.actor == "cli")] | length')" = 2 ] \
  && ok "audit: tsa.create for the first TSA and its replacement" || fail "audit tsa.create"

# 17. Managed signing keys: the key stays on the server; CLI, API refusals, renewal, web UI, retire
"$SRV" --data-dir "$D" team create builds --names '*.build.lan' --profile code-signing >/dev/null
echo "dora-password-123" | "$SRV" --data-dir "$D" user add dora --password-stdin >/dev/null
echo "eve-password-1234" | "$SRV" --data-dir "$D" user add eve --password-stdin >/dev/null
echo "finn-password-123" | "$SRV" --data-dir "$D" user add finn --password-stdin >/dev/null
echo "skadm-password-12" | "$SRV" --data-dir "$D" user add skadm --admin --password-stdin >/dev/null
"$SRV" --data-dir "$D" team add-member builds dora --role admin >/dev/null
"$SRV" --data-dir "$D" team add-member builds eve --role viewer >/dev/null
sk() { "$SRV" --data-dir "$D" signing-key "$@"; }
sk create release --team builds --cn "Homelab Release Signing" > "$W/sk-create.txt"
contains '^  team          builds$' < "$W/sk-create.txt" && contains '^  key           rsa3072, sealed in the database$' < "$W/sk-create.txt" \
  && contains 'CN=Homelab Release Signing' < "$W/sk-create.txt" \
  && ok "signing-key create: an RSA-3072 key sealed in the database and a code-signing certificate" || fail "signing-key create $(cat "$W/sk-create.txt")"
SKS=$(awk '/^  certificate/ {print $2}' "$W/sk-create.txt")
sk show release | contains 'the key opens and matches the certificate' && ok "signing-key show opens the key and checks it against the certificate" || fail "signing-key show"
! sk create release >/dev/null 2>&1 && ! sk create Bad_Name >/dev/null 2>&1 && ! sk create x --key-label y >/dev/null 2>&1 \
  && ok "signing-key create refuses a duplicate, a bad name, and a token label without a token" || fail "signing-key create refusals"
sk list | contains -E '^release +builds +rsa3072 +file +- +active$' && ok "signing-key list" || fail "signing-key list $(sk list)"
"${C[@]}" "${AUTH[@]}" "$U/api/v1/certificates/$SKS" | jq -e '.profile == "code-signing" and .exportable == false and .has_key == false' >/dev/null \
  && ok "the certificate is code-signing, not exportable, no key" || fail "managed certificate JSON"
openssl x509 -in <("${C[@]}" "${AUTH[@]}" "$U/api/v1/certificates/$SKS" | jq -r .certificate_pem) -noout -ext extendedKeyUsage | contains 'Code Signing' \
  && ok "the managed certificate has the codeSigning EKU" || fail "managed certificate EKU"
[ "$(code "${AUTH[@]}" "$U/api/v1/certificates/$SKS/key.pem")" = 403 ] && contains 'never leaves the server' < "$W/last.json" \
  && [ "$(code "${AUTH[@]}" -d '{"password":"pfx-password-1"}' "$U/api/v1/certificates/$SKS/pfx")" = 403 ] \
  && ok "API: key.pem and PFX of a managed key are refused (403)" || fail "API managed key downloads $(cat "$W/last.json")"
# Ordinary code-signing certificates keep their downloadable key.
"${C[@]}" "${AUTH[@]}" -d '{"profile":"code-signing","common_name":"Plain Code Signing"}' "$U/api/v1/certificates" > "$W/cs-plain.json"
CPS=$(jq -r .certificate.serial "$W/cs-plain.json")
[ "$(code "${AUTH[@]}" "$U/api/v1/certificates/$CPS/key.pem")" = 200 ] && [ "$(code "${AUTH[@]}" -d '{"password":"pfx-password-1"}' "$U/api/v1/certificates/$CPS/pfx")" = 200 ] \
  && ok "API: an ordinary code-signing certificate still downloads its key and PFX" || fail "ordinary code-signing downloads"
# The web UI: admin, a team admin, a team viewer and an outsider.
SA="$W/skadm.cookies" SD="$W/dora.cookies" SE="$W/eve.cookies" SF="$W/finn.cookies"
pwlogin "$SA" skadm skadm-password-12 >/dev/null; pwlogin "$SD" dora dora-password-123 >/dev/null
pwlogin "$SE" eve eve-password-1234 >/dev/null; pwlogin "$SF" finn finn-password-123 >/dev/null
[ "$(code -b "$SA" "$U/certs/$SKS/key.pem")" = 403 ] && "${C[@]}" -b "$SA" "$U/certs/$SKS/bundle.zip" -o "$W/sk.zip" \
  && ! unzip -l "$W/sk.zip" | grep -q '\.key$' && "${C[@]}" -b "$SA" "$U/certs/$SKS" | contains 'managed signing key <a href="/signing/release">release</a>' \
  && ok "web: key.pem refused, the ZIP has no key, the certificate page names the managed key" || fail "web managed key downloads"
SAX=$(csrf "$SA")
BUILDS=$("${C[@]}" -b "$SA" "$U/signing" | grep -o '<option value="[0-9]*" >builds</option>' | grep -o '[0-9]\+')
[ "$(code -b "$SA" --data-urlencode "csrf=$SAX" -d "name=web-key&team=$BUILDS&cn=Web+Signing&days=365&key_type=ecdsa-p256&store=file&approval=on" "$U/signing")" = 303 ] \
  && "${C[@]}" -b "$SA" "$U/signing/web-key" | contains 'Every signature needs a second person' \
  && sk show web-key | contains 'ecdsa-p256, sealed in the database' && ok "web: an admin creates an ECDSA key with approval required" || fail "web create signing key"
"${C[@]}" -b "$SA" --data-urlencode "csrf=$SAX" -d "name=web-key&key_type=rsa3072" "$U/signing" | contains 'already exists' \
  && "${C[@]}" -b "$SA" --data-urlencode "csrf=$SAX" -d "name=-x&key_type=rsa3072" "$U/signing" | contains 'invalid signing key name' \
  && ok "web: duplicate and invalid names are shown on the form" || fail "web create refusals"
"${C[@]}" -b "$SD" "$U/" | contains 'href="/signing"' && "${C[@]}" -b "$SD" "$U/signing" | contains 'href="/signing/release"' \
  && ! "${C[@]}" -b "$SD" "$U/signing" | grep -q 'Create signing key' \
  && [ "$(code -b "$SD" --data-urlencode "csrf=$(csrf "$SD")" -d "name=dora-key&key_type=rsa3072" "$U/signing")" = 403 ] \
  && ok "web: a team admin sees the Signing page and the team's keys, but can't create keys" || fail "web team admin signing"
[ "$(code -b "$SE" "$U/signing/release")" = 200 ] && ! "${C[@]}" -b "$SE" "$U/" | grep -q 'href="/signing"' \
  && [ "$(code -b "$SF" "$U/signing/release")" = 404 ] && ! "${C[@]}" -b "$SF" "$U/signing" | grep -q 'release' \
  && [ "$(code -b "$SE" --data-urlencode "csrf=$(csrf "$SE")" "$U/signing/release/retire")" = 403 ] \
  && ok "web: a team viewer can look but not retire; an outsider doesn't see the key" || fail "web signing visibility"
# Renewal keeps the key and moves it to the new certificate.
"${C[@]}" "${AUTH[@]}" -d '{}' "$U/api/v1/certificates/$SKS/renew" > "$W/sk-renew.json"
SKS2=$(jq -r .certificate.serial "$W/sk-renew.json")
jq -e '.certificate.exportable == false and .private_key == null' "$W/sk-renew.json" >/dev/null && sk show release | contains "^  certificate   $SKS2 " \
  && sk show release | contains 'the key opens and matches the certificate' \
  && ok "renewal: the new certificate is not exportable either, and the key follows it" || fail "managed renewal $(cat "$W/sk-renew.json")"
sk update release --approval on | contains 'required (four-eyes)' && sk update release --approval off | contains 'not required' \
  && ok "signing-key update --approval on/off" || fail "signing-key update"
"${C[@]}" -b "$SA" -o /dev/null --data-urlencode "csrf=$SAX" "$U/signing/web-key/approval"
sk show web-key | contains 'not required' && ok "web: the approval switch" || fail "web approval switch"
# Retiring revokes the certificate; the key can't be used any more.
"${C[@]}" -b "$SA" --data-urlencode "csrf=$SAX" "$U/signing/web-key/retire" | contains 'Retired: the key can no longer sign' \
  && sk retire release | contains 'status        retired' && ! sk retire release >/dev/null 2>&1 \
  && ok "retire, from the web and the CLI (twice is refused)" || fail "retire signing keys"
WKS=$(sk show web-key | awk '/^  certificate/ {print $2}')
"${C[@]}" "${AUTH[@]}" "$U/api/v1/certificates/$SKS2" | jq -e '.status == "revoked" and .revocation_reason == "cessationOfOperation"' >/dev/null \
  && "${C[@]}" "${AUTH[@]}" "$U/api/v1/certificates/$WKS" | jq -e '.status == "revoked"' >/dev/null \
  && ! sk show release | grep -q 'key check' && ! sk update release --approval on >/dev/null 2>&1 \
  && ok "retired keys: certificates revoked (cessationOfOperation), no key check, no more changes" || fail "retired key state"
"${C[@]}" "${AUTH[@]}" "$U/api/v1/audit?limit=1000" > "$W/sk-audit.json"
[ "$(jq '[.[] | select(.action == "signing_key.create")] | length' "$W/sk-audit.json")" = 2 ] \
  && [ "$(jq '[.[] | select(.action == "signing_key.retire")] | length' "$W/sk-audit.json")" = 2 ] \
  && jq -e 'any(.[]; .action == "signing_key.create" and .target == "signing-key:web-key" and .actor == "web:skadm")' "$W/sk-audit.json" >/dev/null \
  && jq -e 'any(.[]; .action == "signing_key.update" and .detail.require_approval == true)' "$W/sk-audit.json" >/dev/null \
  && ok "audit: signing_key.create, update and retire" || fail "signing key audit"

# 18. Signing API: sign digests with managed keys, scopes and key grants, four-eyes approval
sk create rel --team builds --cn "Homelab Build Signing" >/dev/null
sk create rel-ec --team builds --cn "Homelab EC Signing" --key-type ecdsa-p256 --approval >/dev/null
sk create adm-key --cn "Admin Signing" --key-type ecdsa-p384 >/dev/null
TT=$("$SRV" --data-dir "$D" token ci-sign --team builds --scope sign 2>/dev/null)
TR=$("$SRV" --data-dir "$D" token ci-rel --team builds --scope sign --signing-key rel 2>/dev/null)
TG=$("$SRV" --data-dir "$D" token adm-sign --scope sign --signing-key adm-key 2>/dev/null)
TX=$("$SRV" --data-dir "$D" token ci-star --team builds 2>/dev/null)
! "$SRV" --data-dir "$D" token g-nokeys --scope sign >/dev/null 2>&1 \
  && ! "$SRV" --data-dir "$D" token t-other --team builds --scope sign --signing-key adm-key >/dev/null 2>&1 \
  && ! "$SRV" --data-dir "$D" token t-nosign --team builds --scope read --signing-key rel >/dev/null 2>&1 \
  && ! "$SRV" --data-dir "$D" token t-missing --scope sign --signing-key nope >/dev/null 2>&1 \
  && ok "token: a global sign token lists its keys; listed keys exist, belong to the team and need the sign scope" || fail "sign token refusals"
printf 'authenticated attributes' > "$W/sg-msg.bin"
D256=$(openssl dgst -sha256 -binary "$W/sg-msg.bin" | base64 -w0)
D384=$(openssl dgst -sha384 -binary "$W/sg-msg.bin" | base64 -w0)
sg() { code -H "Authorization: Bearer $1" -H 'Content-Type: application/json' -d "$2" "$U/api/v1/sign"; }
body() { printf '{"key":"%s","digest_alg":"%s","digest":"%s","file_name":"%s","reason":"e2e"}' "$1" "$2" "$3" "${4:-setup.exe}"; }
# Verify the base64 signature in last.json (or $3) for key $1, digest algorithm $2, cert fetched with token $4.
sgverify() {
  "${C[@]}" -H "Authorization: Bearer $4" "$U/api/v1/sign/keys/$1/cert" -o "$W/sg-$1.pem"
  jq -r "${3:-.signature}" "$W/last.json" | base64 -d > "$W/sg.sig"
  openssl dgst "-$2" -verify <(openssl x509 -in "$W/sg-$1.pem" -pubkey -noout) -signature "$W/sg.sig" "$W/sg-msg.bin" | grep -q 'Verified OK'
}
[ "$(sg "$TT" "$(body rel sha256 "$D256")")" = 200 ] && jq -e '.status == "signed" and .key == "rel"' "$W/last.json" >/dev/null && sgverify rel sha256 .signature "$TT" \
  && openssl dgst -sha256 -binary "$W/sg-msg.bin" > "$W/sg-msg.dig" \
  && openssl pkeyutl -verify -pubin -inkey <(openssl x509 -in "$W/sg-rel.pem" -pubkey -noout) -in "$W/sg-msg.dig" -sigfile "$W/sg.sig" -pkeyopt digest:sha256 | contains 'Signature Verified Successfully' \
  && ok "sign: a team token signs a SHA-256 digest with an RSA key at once (openssl dgst and pkeyutl verify)" || fail "sign rsa sha256 $(cat "$W/last.json")"
[ "$(sg "$TT" "$(body rel sha384 "$D384")")" = 200 ] && sgverify rel sha384 .signature "$TT" \
  && [ "$(sg "$TG" "$(body adm-key sha384 "$D384")")" = 200 ] && sgverify adm-key sha384 .signature "$TG" \
  && ok "sign: SHA-384 with RSA, and with a P-384 key through a global token that lists it" || fail "sign sha384 $(cat "$W/last.json")"
openssl x509 -inform DER -in <("${C[@]}" -H "Authorization: Bearer $TT" "$U/api/v1/sign/keys/rel/cert?format=der") -noout -subject | contains 'Homelab Build Signing' \
  && [ "$("${C[@]}" -H "Authorization: Bearer $TT" "$U/api/v1/sign/keys/rel/cert?chain=true" | grep -c 'BEGIN CERTIFICATE')" = 2 ] \
  && ok "sign: the key's certificate in DER, and PEM with the chain" || fail "sign key cert formats"
[ "$("${C[@]}" -H "Authorization: Bearer $TT" "$U/api/v1/sign/keys" | jq -c '[.[].name]')" = '["rel","rel-ec"]' ] \
  && [ "$("${C[@]}" -H "Authorization: Bearer $TR" "$U/api/v1/sign/keys" | jq -c '[.[].name]')" = '["rel"]' ] \
  && "${C[@]}" -H "Authorization: Bearer $TT" "$U/api/v1/sign/keys" | jq -e '.[] | select(.name == "rel-ec") | .digest_algs == ["sha256"] and .require_approval' >/dev/null \
  && ok "sign/keys: a team token sees its team's active keys; a token with a key list only those" || fail "sign/keys $("${C[@]}" -H "Authorization: Bearer $TT" "$U/api/v1/sign/keys")"
[ "$(sg "$TX" "$(body rel sha256 "$D256")")" = 403 ] && contains "'sign' scope" < "$W/last.json" \
  && [ "$(sg "$TOKEN" "$(body rel sha256 "$D256")")" = 403 ] \
  && ok "sign: '*' tokens don't have the sign scope (403)" || fail "sign without scope $(cat "$W/last.json")"
[ "$(sg "$TR" "$(body rel-ec sha256 "$D256")")" = 403 ] && [ "$(sg "$TT" "$(body adm-key sha384 "$D384")")" = 404 ] \
  && [ "$(sg "$TG" "$(body rel sha256 "$D256")")" = 404 ] \
  && ok "sign: keys outside the token's list are refused; other teams' keys look missing (404)" || fail "sign key grants $(cat "$W/last.json")"
[ "$(sg "$TT" "$(body rel-ec sha384 "$D384")")" = 400 ] && contains 'signs sha256 digests' < "$W/last.json" \
  && [ "$(sg "$TT" "$(body rel sha256 "$D384")")" = 400 ] && [ "$(sg "$TT" "$(body rel sha256 'not*base64')")" = 400 ] \
  && [ "$(sg "$TT" "$(body rel md5 "$D256")")" = 400 ] && [ "$(sg "$TT" "$(body rel sha256 "$D256" 'a\u0007b')")" = 400 ] \
  && [ "$(sg "$TT" "{\"key\":\"rel\",\"digest\":\"$D256\"}")" = 422 ] \
  && [ "$(sg "$TT" "{\"key\":\"rel\",\"digest\":\"$D256\",\"file_name\":\"x\",\"reason\":\"$(head -c 600 /dev/zero | tr '\0' r)\"}")" = 400 ] \
  && [ "$(sg "$TT" "{\"key\":\"rel\",\"digest\":\"$D256\",\"file_name\":\"x\",\"reason\":\"$(head -c 9000 /dev/zero | tr '\0' r)\"}")" = 413 ] \
  && ok "sign: wrong algorithm for the curve, digest length, base64, algorithm, control characters, missing file name, long reason, 8 KiB body" || fail "sign input checks $(cat "$W/last.json")"
# Approval: the request waits; a token never approves; the requester can't approve their own.
[ "$(sg "$TT" "$(body rel-ec sha256 "$D256" app.msi)")" = 202 ] && RID=$(jq -r .request_id "$W/last.json") \
  && jq -e '.status == "pending" and .signature == null and .requested_by == "token:builds/ci-sign"' "$W/last.json" >/dev/null \
  && [ "$(code -H "Authorization: Bearer $TT" "$U/api/v1/sign/$RID")" = 200 ] && jq -e '.status == "pending"' "$W/last.json" >/dev/null \
  && [ "$(code -H "Authorization: Bearer $TR" "$U/api/v1/sign/$RID")" = 404 ] \
  && [ "$(code -H "Authorization: Bearer $TT" -X POST "$U/api/v1/sign/$RID/approve")" = 403 ] \
  && ok "approval: 202 with a request id; the requester polls it, another token can't see it, and tokens can't approve" || fail "approval request $(cat "$W/last.json")"
devlogin "$W/cli-dora"; approve "$SD" "$UC" >/dev/null; wait $DLPID
DTOK=$(clitoken "$W/cli-dora")
[ "$(sg "$DTOK" "$(body rel-ec sha256 "$D256" dora.msi)")" = 202 ] && DRID=$(jq -r .request_id "$W/last.json") \
  && [ "$(code -H "Authorization: Bearer $DTOK" -X POST "$U/api/v1/sign/$DRID/approve")" = 403 ] && contains 'four-eyes' < "$W/last.json" \
  && [ "$("${C[@]}" -H "Authorization: Bearer $DTOK" "$U/api/v1/sign/requests" | jq -c "[.[].id] | sort")" = "$(jq -nc --arg a "$RID" --arg b "$DRID" '[$a,$b] | sort')" ] \
  && ok "approval: a team admin signs from the CLI session too, can't approve their own request, and lists the pending ones" || fail "approval four-eyes $(cat "$W/last.json")"
[ "$(code -H "Authorization: Bearer $DTOK" -H 'Content-Type: application/json' -d '{"note":"release 1.2"}' "$U/api/v1/sign/$RID/approve")" = 200 ] \
  && jq -e '.status == "signed" and .decided_by == "cli:dora" and .note == "release 1.2"' "$W/last.json" >/dev/null \
  && [ "$(code -H "Authorization: Bearer $TT" "$U/api/v1/sign/$RID")" = 200 ] && sgverify rel-ec sha256 .signature "$TT" \
  && [ "$(code -H "Authorization: Bearer $DTOK" -X POST "$U/api/v1/sign/$RID/approve")" = 400 ] \
  && ok "approval: the team admin approves the token's request; the token fetches an ECDSA signature that verifies; no second decision" || fail "approval sign $(cat "$W/last.json")"
DX=$(csrf "$SE")
[ "$(code -b "$SE" --data-urlencode "csrf=$DX" "$U/signing/rel-ec/requests/$DRID/approve")" = 404 ] \
  && [ "$(code -b "$SF" --data-urlencode "csrf=$(csrf "$SF")" "$U/signing/rel-ec/requests/$DRID/approve")" = 404 ] \
  && ! "${C[@]}" -b "$SE" "$U/signing/rel-ec" | grep -q '<h2>Requests</h2>' \
  && "${C[@]}" -b "$SD" "$U/signing/rel-ec" | contains 'your request: someone else decides' \
  && ok "web: a viewer and an outsider can't decide; the requester sees their request but no buttons" || fail "web decide refusals"
"${C[@]}" -b "$SA" --data-urlencode "csrf=$SAX" "$U/signing/rel-ec/requests/$DRID/approve" | contains 'Approved and signed dora.msi for cli:dora' \
  && [ "$(code -H "Authorization: Bearer $DTOK" "$U/api/v1/sign/$DRID")" = 200 ] && sgverify rel-ec sha256 .signature "$DTOK" \
  && ok "web: an administrator approves the team admin's request; the signature verifies" || fail "web approve $(cat "$W/last.json")"
sg "$TT" "$(body rel-ec sha256 "$D256" deny.msi)" >/dev/null; NRID=$(jq -r .request_id "$W/last.json")
[ "$(code -H "Authorization: Bearer $DTOK" -H 'Content-Type: application/json' -d '{"note":"not a release build"}' "$U/api/v1/sign/$NRID/deny")" = 200 ] \
  && [ "$(code -H "Authorization: Bearer $TT" "$U/api/v1/sign/$NRID")" = 200 ] && jq -e '.status == "denied" and .signature == null and .note == "not a release build"' "$W/last.json" >/dev/null \
  && ok "approval: a denied request has no signature and carries the note" || fail "deny $(cat "$W/last.json")"
sg "$TT" "$(body rel-ec sha256 "$D256" late.msi)" >/dev/null; ERID=$(jq -r .request_id "$W/last.json")
python3 -I -c 'import sqlite3,sys,time; c=sqlite3.connect(sys.argv[1]); c.execute("UPDATE sign_requests SET expires_at=? WHERE id=?", (int(time.time())-1, sys.argv[2])); c.commit()' "$D/notario.db" "$ERID"
[ "$(code -H "Authorization: Bearer $TT" "$U/api/v1/sign/$ERID")" = 200 ] && jq -e '.status == "expired"' "$W/last.json" >/dev/null \
  && [ "$(code -H "Authorization: Bearer $DTOK" -X POST "$U/api/v1/sign/$ERID/approve")" = 400 ] && contains 'is expired' < "$W/last.json" \
  && ok "approval: a request past its hour is expired and can't be approved" || fail "expiry $(cat "$W/last.json")"
sg "$TT" "$(body rel-ec sha256 "$D256" orphan.msi)" >/dev/null; ORID=$(jq -r .request_id "$W/last.json")
sk retire rel-ec >/dev/null
[ "$(code -H "Authorization: Bearer $TT" "$U/api/v1/sign/$ORID")" = 200 ] && jq -e '.status == "denied" and (.note | test("retired"))' "$W/last.json" >/dev/null \
  && [ "$(sg "$TT" "$(body rel-ec sha256 "$D256")")" = 400 ] && contains 'retired' < "$W/last.json" \
  && ok "retire: pending requests are denied and the key signs no more" || fail "retire with pending $(cat "$W/last.json")"
"${C[@]}" -b "$SA" --data-urlencode "csrf=$SAX" -d "name=web-sign&scope=sign&expires=never" "$U/tokens" | contains 'must list its signing keys' \
  && "${C[@]}" -b "$SA" --data-urlencode "csrf=$SAX" -d "name=web-sign&scope=sign&expires=never&signing_keys=adm-key" "$U/tokens" | contains 'signing keys: adm-key' \
  && ok "web: a global token with sign needs signing keys; with them it is created" || fail "web sign token"
curl -fsS -H "Authorization: Bearer e2e-metrics-token" "http://127.0.0.1:$MET/metrics" > "$W/sg-metrics.txt"
contains 'notario_signatures_total{outcome="signed"} 5' < "$W/sg-metrics.txt" && contains 'notario_signatures_total{outcome="pending"} 5' < "$W/sg-metrics.txt" \
  && contains 'notario_signatures_total{outcome="denied"} 1' < "$W/sg-metrics.txt" && contains 'notario_signatures_total{outcome="refused"}' < "$W/sg-metrics.txt" \
  && ok "metrics count signatures by outcome" || fail "sign metrics $(grep signatures "$W/sg-metrics.txt")"
"${C[@]}" "${AUTH[@]}" "$U/api/v1/audit?limit=1000" > "$W/sg-audit.json"
jq -e --arg d "$(openssl dgst -sha256 -binary "$W/sg-msg.bin" | xxd -p -c 64)" 'any(.[]; .action == "sign.issue" and .outcome == "ok" and .detail.digest == $d and .detail.file_name == "setup.exe" and .actor == "token:builds/ci-sign")' "$W/sg-audit.json" >/dev/null \
  && jq -e 'any(.[]; .action == "sign.issue" and .detail.file_name == "app.msi" and .detail.approved_by == "cli:dora")' "$W/sg-audit.json" >/dev/null \
  && jq -e 'any(.[]; .action == "sign.approve" and .outcome == "denied" and (.detail.reason | test("four-eyes")))' "$W/sg-audit.json" >/dev/null \
  && jq -e 'any(.[]; .action == "sign.deny" and .actor == "cli:dora")' "$W/sg-audit.json" >/dev/null \
  && jq -e 'any(.[]; .action == "sign.request" and .outcome == "denied" and .actor == "token:builds/ci-star")' "$W/sg-audit.json" >/dev/null \
  && jq -e 'any(.[]; .action == "sign.request" and .outcome == "ok" and .detail.file_name == "app.msi")' "$W/sg-audit.json" >/dev/null \
  && ok "audit: sign.request, sign.approve (incl. the four-eyes refusal), sign.deny and sign.issue with digest and file name" || fail "sign audit"

# 19. notario sign: digest files, approval wait, and the signtool sequence (a fake signtool on Linux)
SGENV=(env NOTARIO_URL="https://127.0.0.1:$HTTPS" NOTARIO_CA_FILE="$W/root/root.crt" NOTARIO_TOKEN="$TT")
mkdir -p "$W/sgc"
cp "$W/sg-msg.bin" "$W/sgc/app.exe"
openssl dgst -sha256 -binary "$W/sgc/app.exe" | base64 -w0 > "$W/sgc/app.exe.dig"
"${SGENV[@]}" "$NOTARIO" sign digest --key rel --reason "e2e client" "$W/sgc/app.exe.dig" > "$W/sgc/out.txt"
base64 -d "$W/sgc/app.exe.dig.signed" > "$W/sgc/app.sig"
contains 'app.exe.dig.signed$' < "$W/sgc/out.txt" && [ "$(tail -c1 "$W/sgc/app.exe.dig.signed" | xxd -p)" != 0a ] \
  && openssl dgst -sha256 -verify <(openssl x509 -in "$W/sg-rel.pem" -pubkey -noout) -signature "$W/sgc/app.sig" "$W/sgc/app.exe" | contains 'Verified OK' \
  && "${C[@]}" "${AUTH[@]}" "$U/api/v1/audit?action=sign.issue" | jq -e 'any(.[]; .detail.file_name == "app.exe" and .detail.reason == "e2e client")' >/dev/null \
  && ok "notario sign digest: writes <file>.dig.signed (base64, no newline) that verifies; the audit names app.exe" || fail "notario sign digest $(cat "$W/sgc/out.txt")"
! "${SGENV[@]}" "$NOTARIO" sign digest --key adm-key "$W/sgc/app.exe.dig" >/dev/null 2>&1 \
  && printf '<html>' > "$W/sgc/bad.dig" && ! "${SGENV[@]}" "$NOTARIO" sign digest --key rel "$W/sgc/bad.dig" > "$W/sgc/bad.out" 2>&1 \
  && contains 'does not hold a base64 digest' < "$W/sgc/bad.out" \
  && ok "notario sign digest: refuses a key the token can't use and a file that isn't a digest" || fail "notario sign digest refusals"
# Approval: the client waits until a team admin approves.
sk update rel --approval on >/dev/null
rm -f "$W/sgc/app.exe.dig.signed"
"${SGENV[@]}" "$NOTARIO" sign digest --key rel "$W/sgc/app.exe.dig" > "$W/sgc/wait.out" 2> "$W/sgc/wait.err" &
SGPID=$!
for _ in $(seq 100); do grep -q 'waiting for approval' "$W/sgc/wait.err" 2>/dev/null && break; sleep 0.1; done
WRID=$(grep -o 'request [0-9a-f]\{32\}' "$W/sgc/wait.err" | awk '{print $2}')
code -H "Authorization: Bearer $DTOK" -X POST "$U/api/v1/sign/$WRID/approve" >/dev/null
wait $SGPID && contains 'approved by cli:dora' < "$W/sgc/wait.err" && [ -s "$W/sgc/app.exe.dig.signed" ] \
  && ok "notario sign digest: waits for approval, then writes the signature" || fail "notario sign wait $(cat "$W/sgc/wait.err")"
"${SGENV[@]}" "$NOTARIO" sign digest --key rel "$W/sgc/app.exe.dig" > /dev/null 2> "$W/sgc/deny.err" &
SGPID=$!
for _ in $(seq 100); do grep -q 'waiting for approval' "$W/sgc/deny.err" 2>/dev/null && break; sleep 0.1; done
WRID=$(grep -o 'request [0-9a-f]\{32\}' "$W/sgc/deny.err" | awk '{print $2}')
code -H "Authorization: Bearer $DTOK" -H 'Content-Type: application/json' -d '{"note":"wrong branch"}' "$U/api/v1/sign/$WRID/deny" >/dev/null
if wait $SGPID; then fail "notario sign succeeded after a denial"; fi
contains 'denied by cli:dora: wrong branch' < "$W/sgc/deny.err" && ok "notario sign digest: a denial ends it with the approver's note" || fail "notario sign deny $(cat "$W/sgc/deny.err")"
sk update rel --approval off >/dev/null
# `notario sign file` with a stand-in for signtool that does what /dg, /di and timestamp do.
cat > "$W/sgc/signtool" <<'FAKE'
#!/usr/bin/env bash
set -euo pipefail
log="$(dirname "$0")/signtool.log"; echo "$*" >> "$log"
case "$1" in
  sign)
    if [ "$2" = /fd ]; then alg=$3; cert=$5; dir=$7; shift 7
      openssl x509 -inform DER -in "$cert" -noout >/dev/null
      for f in "$@"; do openssl dgst "-$alg" -binary "$f" | base64 -w0 > "$dir/$(basename "$f").dig"; done
    else dir=$3; shift 3; cert=$(ls "$dir"/*.cer | head -1)
      for f in "$@"; do base64 -d "$dir/$(basename "$f").dig.signed" > "$dir/s"
        openssl dgst -sha256 -verify <(openssl x509 -inform DER -in "$cert" -pubkey -noout) -signature "$dir/s" "$f" >/dev/null
        echo "embedded $(basename "$f")" >> "$log"; done
    fi ;;
  timestamp) url=$3; shift 5
    for f in "$@"; do openssl ts -query -data "$f" -sha256 -cert -out "$f.tsq" 2>/dev/null
      curl -fsS --connect-to ca.lan::127.0.0.1: -H 'Content-Type: application/timestamp-query' --data-binary @"$f.tsq" "$url" -o "$f.tsr"
      openssl ts -verify -data "$f" -in "$f.tsr" -CAfile "$FAKE_CA" >/dev/null 2>&1 && echo "timestamped $(basename "$f")" >> "$log"; done ;;
  *) exit 2 ;;
esac
FAKE
chmod +x "$W/sgc/signtool"
printf 'second file' > "$W/sgc/lib.dll"
"${SGENV[@]}" FAKE_CA="$W/root/root.crt" NOTARIO_SIGNTOOL="$W/sgc/signtool" "$NOTARIO" sign file --key rel "$W/sgc/app.exe" "$W/sgc/lib.dll" > "$W/sgc/file.out"
contains 'signed and timestamped: .*app.exe' < "$W/sgc/file.out" && contains 'embedded app.exe' < "$W/sgc/signtool.log" && contains 'embedded lib.dll' < "$W/sgc/signtool.log" \
  && contains 'timestamped lib.dll' < "$W/sgc/signtool.log" && contains "^timestamp /tr http://ca.lan:$HTTP/tsa /td sha256 " < "$W/sgc/signtool.log" \
  && contains '^sign /fd sha256 /f .*rel.cer /dg ' < "$W/sgc/signtool.log" && ! ls -d "${TMPDIR:-/tmp}"/notario-sign-* >/dev/null 2>&1 \
  && ok "notario sign file: signtool /dg, the signing call, /di and timestamp /tr for two files; the work dir is removed" || fail "notario sign file $(cat "$W/sgc/file.out" "$W/sgc/signtool.log")"
! "${SGENV[@]}" NOTARIO_SIGNTOOL="$W/sgc/signtool" "$NOTARIO" sign file --key rel "$W/sgc/app.exe" "$W/sgc/app.exe" >/dev/null 2>&1 \
  && ! "${SGENV[@]}" NOTARIO_SIGNTOOL=/nonexistent "$NOTARIO" sign file --key rel "$W/sgc/app.exe" >/dev/null 2>&1 \
  && ! "${SGENV[@]}" NOTARIO_SIGNTOOL="$W/sgc/signtool" "$NOTARIO" sign file --key rel --tsa "https://ca.lan/tsa" "$W/sgc/app.exe" > "$W/sgc/https.out" 2>&1 \
  && contains 'only takes http://' < "$W/sgc/https.out" \
  && ok "notario sign file: refuses two files with the same name, an https:// TSA (signtool rejects it), and reports a missing signtool" || fail "notario sign file refusals"

# 20. OCSP responder: ocsp init, AIA, openssl ocsp (good, revoked, unknown, nonce), GET and the cache, stapling
OH="http://127.0.0.1:$HTTP"
opost() { curl -sS -H 'Content-Type: application/ocsp-request' --data-binary @"$1" "$OH/ocsp" -o "$2" -w '%{http_code}'; }
"${C[@]}" "${AUTH[@]}" -d '{"common_name":"before-ocsp.lan","days":30}' "$U/api/v1/certificates" > "$W/ocsp-before.json"
jq -r .certificate_pem "$W/ocsp-before.json" > "$W/ocsp-before.pem"
openssl ocsp -issuer "$W/intermediate.crt" -cert "$W/ocsp-before.pem" -reqout "$W/ocsp-pre.req" >/dev/null 2>&1
[ "$(opost "$W/ocsp-pre.req" /dev/null)" = 503 ] && [ "$(curl -s -o /dev/null -w '%{http_code}' "$OH/ca/ocsp.crt")" = 404 ] \
  && ! openssl x509 -in "$W/ocsp-before.pem" -noout -ext authorityInfoAccess | contains 'OCSP' \
  && ok "/ocsp answers 503 until ocsp init has run, and certificates carry no OCSP URL" || fail "/ocsp before ocsp init"
"$SRV" --data-dir "$D" ocsp init > "$W/ocsp-init.txt"
[ -e "$D/ocsp.key" ] && grep -q 'NOTARIO SEALED KEY' "$D/ocsp.key" && contains 'Restart the server' < "$W/ocsp-init.txt" \
  && ok "ocsp init: a sealed key file and a certificate" || fail "ocsp init $(cat "$W/ocsp-init.txt")"
openssl x509 -in "$D/ocsp.crt" -noout -text > "$W/ocsp-crt.txt"
grep -A1 'Extended Key Usage' "$W/ocsp-crt.txt" | contains -x ' *OCSP Signing' && contains 'OCSP No Check' < "$W/ocsp-crt.txt" \
  && contains 'NIST CURVE: P-256' < "$W/ocsp-crt.txt" && ! contains 'OCSP - URI' < "$W/ocsp-crt.txt" \
  && openssl verify -CAfile "$W/root/root.crt" -untrusted "$W/intermediate.crt" -purpose ocsphelper "$D/ocsp.crt" >/dev/null \
  && ok "OCSP certificate: P-256, EKU OCSPSigning, ocsp-nocheck, no OCSP URL of its own" || fail "OCSP certificate $(cat "$W/ocsp-crt.txt")"
"$SRV" --data-dir "$D" ocsp init > "$W/ocsp-init2.txt" 2>&1 && fail "a second ocsp init without --replace was accepted" || true
contains 'already set up' < "$W/ocsp-init2.txt" && ok "a second ocsp init without --replace is refused" || fail "ocsp init twice $(cat "$W/ocsp-init2.txt")"
"$SRV" --data-dir "$D" status | contains '^OCSP: .*OCSP Responder.*key file ocsp.key, sealed' && ok "status shows the OCSP responder" || fail "status OCSP line"
tsa_restart
curl -fsS "$OH/ca/ocsp.crt" | cmp - "$D/ocsp.crt" && "${C[@]}" "${AUTH[@]}" "$U/api/v1/ca" | jq -e --arg u "http://ca.lan:$HTTP/ocsp" '.urls.ocsp == $u' >/dev/null \
  && ok "/ca/ocsp.crt serves the responder certificate, /api/v1/ca lists urls.ocsp" || fail "/ca/ocsp.crt or urls.ocsp"

"${C[@]}" "${AUTH[@]}" -d '{"common_name":"ocsp.lan","sans":["127.0.0.1"],"days":30}' "$U/api/v1/certificates" > "$W/ocsp-leaf.json"
jq -r .certificate_pem "$W/ocsp-leaf.json" > "$W/ocsp-leaf.pem"; jq -r .private_key "$W/ocsp-leaf.json" > "$W/ocsp-leaf.key"
OSERIAL=$(jq -r .certificate.serial "$W/ocsp-leaf.json")
openssl x509 -in "$W/ocsp-leaf.pem" -noout -ext authorityInfoAccess | contains "OCSP - URI:http://ca.lan:$HTTP/ocsp" \
  && ok "new certificates name the responder in their AIA" || fail "AIA OCSP $(openssl x509 -in "$W/ocsp-leaf.pem" -noout -ext authorityInfoAccess)"
# openssl ocsp with a nonce (its default), over HTTP; the responder is found from -url.
ocheck() { openssl ocsp -issuer "$W/intermediate.crt" "$@" -url "$OH/ocsp" -CAfile "$W/root/root.crt" -verify_other "$W/intermediate.crt" 2>&1; }
ocheck -cert "$W/ocsp-leaf.pem" > "$W/ocsp-good.txt"
contains 'Response verify OK' < "$W/ocsp-good.txt" && contains 'ocsp-leaf.pem: good' < "$W/ocsp-good.txt" && ! contains -i 'nonce' < "$W/ocsp-good.txt" \
  && ok "openssl ocsp: good, signature verifies, nonce echoed" || fail "openssl ocsp good $(cat "$W/ocsp-good.txt")"
ocheck -cert "$W/ocsp-before.pem" | contains 'ocsp-before.pem: good' && ok "certificates issued before ocsp init are answered too" || fail "OCSP for an older certificate"
ocheck -serial 0x0badc0ffee | contains '0x0badc0ffee: unknown' && ok "a serial this CA never issued is unknown" || fail "OCSP unknown serial"
openssl ocsp -issuer "$W/self.pem" -cert "$W/ocsp-leaf.pem" -url "$OH/ocsp" -noverify 2>&1 | contains 'unknown' \
  && ok "a CertID naming another issuer is unknown" || fail "OCSP other issuer"
# Without a nonce, over GET (RFC 6960 A.1), twice: the second comes from the cache.
openssl ocsp -issuer "$W/intermediate.crt" -cert "$W/ocsp-leaf.pem" -no_nonce -reqout "$W/ocsp-nn.req" >/dev/null 2>&1
B64=$(base64 -w0 "$W/ocsp-nn.req" | jq -sRr @uri)
curl -fsS -D "$W/ocsp-get.h" "$OH/ocsp/$B64" -o "$W/ocsp-get1.der" && curl -fsS "$OH/ocsp/$B64" -o "$W/ocsp-get2.der" \
  && cmp -s "$W/ocsp-get1.der" "$W/ocsp-get2.der" && contains -i '^cache-control: max-age=' < "$W/ocsp-get.h" \
  && openssl ocsp -issuer "$W/intermediate.crt" -cert "$W/ocsp-leaf.pem" -respin "$W/ocsp-get1.der" -CAfile "$W/root/root.crt" -verify_other "$W/intermediate.crt" 2>&1 | contains 'ocsp-leaf.pem: good' \
  && ok "GET /ocsp/<base64>: good, cacheable, and the same answer again from the cache" || fail "OCSP GET"
"${C[@]}" "${AUTH[@]}" -X POST -d '{"reason":"key-compromise"}' "$U/api/v1/certificates/$OSERIAL/revoke"
ocheck -cert "$W/ocsp-leaf.pem" > "$W/ocsp-revoked.txt"
contains 'ocsp-leaf.pem: revoked' < "$W/ocsp-revoked.txt" && contains 'Reason: keyCompromise' < "$W/ocsp-revoked.txt" \
  && ok "after revocation: revoked, reason keyCompromise" || fail "openssl ocsp revoked $(cat "$W/ocsp-revoked.txt")"
curl -fsS "$OH/ocsp/$B64" -o "$W/ocsp-get3.der"
openssl ocsp -issuer "$W/intermediate.crt" -cert "$W/ocsp-leaf.pem" -respin "$W/ocsp-get3.der" -CAfile "$W/root/root.crt" -verify_other "$W/intermediate.crt" 2>&1 | contains 'ocsp-leaf.pem: revoked' \
  && ok "revocation clears the cache: GET answers revoked at once" || fail "OCSP cache after revoke"
# Refusals: errors inside a 200, or HTTP errors for transport problems.
printf 'not a request' > "$W/ocsp-junk.req"
[ "$(opost "$W/ocsp-junk.req" "$W/ocsp-junk.der")" = 200 ] && [ "$(xxd -p "$W/ocsp-junk.der")" = 30030a0101 ] \
  && ok "a body that is not an OCSPRequest gets malformedRequest" || fail "OCSP malformed"
[ "$(curl -s -o /dev/null -w '%{http_code}' --data-binary @"$W/ocsp-pre.req" -H 'Content-Type: application/octet-stream' "$OH/ocsp")" = 415 ] \
  && ok "/ocsp refuses other content types (415)" || fail "/ocsp content type"
head -c 5000 /dev/zero > "$W/ocsp-big.req"
[ "$(opost "$W/ocsp-big.req" /dev/null)" = 413 ] && ok "/ocsp refuses bodies over 4 KiB (413)" || fail "/ocsp size limit"
# Stapling: an endpoint that staples a response is reported as such.
"${C[@]}" "${AUTH[@]}" -d '{"common_name":"staple.lan","sans":["127.0.0.1"],"days":90}' "$U/api/v1/certificates" > "$W/staple.json"
jq -r .certificate_pem "$W/staple.json" > "$W/staple.pem"; jq -r .private_key "$W/staple.json" > "$W/staple.key"
openssl ocsp -issuer "$W/intermediate.crt" -cert "$W/staple.pem" -url "$OH/ocsp" -respout "$W/staple.ocsp" -noverify >/dev/null 2>&1
SP=18446
# fail() exits at once: make sure the test server goes too, or it holds the port for the next run.
trap 'kill $SPID $TPID 2>/dev/null || true' EXIT
serve_tls -cert "$W/staple.pem" -cert_chain "$W/intermediate.crt" -key "$W/staple.key" -status_file "$W/staple.ocsp"
CSRF=$("${C[@]}" -b "$CJ" "$U/endpoints" | grep -o 'name="csrf" value="[^"]*"' | head -1 | cut -d'"' -f4)
"${C[@]}" -b "$CJ" -o /dev/null --data-urlencode "csrf=$CSRF" -d "host=127.0.0.1&port=$SP" "$U/endpoints"
EPID=$(ep | jq -r .id)
rescan
[ "$(ep | jq -r '[.status, .ocsp_stapled] | join(" ")')" = "ok true" ] && "${C[@]}" -b "$CJ" "$U/endpoints" | contains 'OCSP stapled' \
  && ok "scanner: the endpoint staples OCSP (API and Endpoints page)" || fail "scanner stapling ($(ep))"
kill $TPID; wait $TPID 2>/dev/null || true
serve_tls -cert "$W/staple.pem" -cert_chain "$W/intermediate.crt" -key "$W/staple.key"
rescan
[ "$(ep | jq -r .ocsp_stapled)" = false ] && ok "scanner: without -status_file, not stapled" || fail "scanner not stapled ($(ep))"
kill $TPID; wait $TPID 2>/dev/null || true
curl -fsS -H "Authorization: Bearer e2e-metrics-token" "http://127.0.0.1:$MET/metrics" > "$W/ocsp-metrics.txt"
contains 'notario_ocsp_responses_total{status="good"}' < "$W/ocsp-metrics.txt" && contains 'notario_ocsp_responses_total{status="revoked"}' < "$W/ocsp-metrics.txt" \
  && contains 'notario_ocsp_responses_total{status="unknown"}' < "$W/ocsp-metrics.txt" && contains 'notario_ocsp_responses_total{status="cached"} 1' < "$W/ocsp-metrics.txt" \
  && contains 'notario_ocsp_responses_total{status="malformedRequest"} 1' < "$W/ocsp-metrics.txt" \
  && ok "metrics count OCSP answers by status" || fail "OCSP metrics $(grep ocsp "$W/ocsp-metrics.txt")"
OCSPSERIAL=$(openssl x509 -in "$D/ocsp.crt" -noout -serial | cut -d= -f2 | tr 'A-F' 'a-f' | sed 's/^0*//')
"${C[@]}" "${AUTH[@]}" "$U/api/v1/certificates/$OCSPSERIAL" | jq -e '.profile == "ocsp-signing"' >/dev/null \
  && [ "$("${C[@]}" "${AUTH[@]}" "$U/api/v1/audit?action=ocsp.create" | jq 'length')" = 1 ] \
  && ok "the OCSP certificate is in the inventory (profile ocsp-signing), and ocsp.create is audited" || fail "OCSP certificate inventory or audit"
"$SRV" --data-dir "$D" backup --out "$W/ocsp-backup.tar.gz" >/dev/null
tar -tzf "$W/ocsp-backup.tar.gz" | contains -x 'ocsp.key' && tar -tzf "$W/ocsp-backup.tar.gz" | contains -x 'ocsp.crt' \
  && ok "backup includes ocsp.key and ocsp.crt" || fail "backup OCSP files"

# 21. Certificates from other CAs: found by the scanner, imported, notified, muted, scoped
"${C[@]}" "${AUTH[@]}" "$U/api/v1/external" > "$W/ext0.json"
jq -e 'any(.[]; .subject == "CN=proxmox" and .source == "scan" and (.names | index("127.0.0.1")))' "$W/ext0.json" >/dev/null \
  && "${C[@]}" "${AUTH[@]}" "$U/api/v1/audit?action=external.discover" | jq -e 'any(.[]; .detail.subject == "CN=proxmox")' >/dev/null \
  && ok "the scanner's foreign certificate (section 6d) is in the inventory, and its discovery is audited" || fail "scanned external $(cat "$W/ext0.json")"
PXSHA=$(jq -r '.[] | select(.subject == "CN=proxmox") | .sha256' "$W/ext0.json" | head -1)
"${C[@]}" "${AUTH[@]}" "$U/api/v1/external/$PXSHA" | jq -e --arg e "127.0.0.1:18445" 'any(.endpoints[]; .endpoint == $e) and (.pem | startswith("-----BEGIN CERTIFICATE-----"))' >/dev/null \
  && ok "external detail: the PEM and the endpoint that served it" || fail "external detail"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$W/vpn.key" -out "$W/vpn.pem" -subj "/CN=Vendor VPN" -days 5 \
  -addext subjectAltName=DNS:vpn.payments.lan 2>/dev/null
jq -n --rawfile pem "$W/vpn.pem" '{pem: $pem, note: "renew in the vendor portal"}' > "$W/vpn.json"
[ "$(code "${AUTH[@]}" --data-binary @"$W/vpn.json" "$U/api/v1/external")" = 201 ] && jq -e '.days_left <= 5 and .status == "expiring" and .source == "import"' "$W/last.json" >/dev/null \
  && [ "$(code "${AUTH[@]}" --data-binary @"$W/vpn.json" "$U/api/v1/external")" = 200 ] \
  && ok "import: 201 the first time, 200 when it is already tracked" || fail "external import $(cat "$W/last.json")"
VPNSHA=$(jq -r .sha256 "$W/last.json")
# A token limited to *.k8s.lan sees neither certificate and may not import one outside its names.
[ "$(code "${KA[@]}" "$U/api/v1/external")" = 200 ] && jq -e 'length == 0' "$W/last.json" >/dev/null \
  && [ "$(code "${KA[@]}" "$U/api/v1/external/$VPNSHA")" = 404 ] \
  && [ "$(code "${KA[@]}" --data-binary @"$W/vpn.json" "$U/api/v1/external")" = 403 ] \
  && ok "a team token sees only certificates within its names, and can't import others" || fail "external scoping $(cat "$W/last.json")"
"$SRV" --data-dir "$D" notify run --dry-run > "$W/ext-notify.txt"
contains 'team payments: .*1 external certificate' < "$W/ext-notify.txt" && ok "notify: the team that owns vpn.payments.lan is told it expires" || fail "external notify $(cat "$W/ext-notify.txt")"
"$NOTARIO" external list --expiring 30 | contains 'CN=Vendor VPN' && "$NOTARIO" external list --json | jq -e 'length >= 2' >/dev/null \
  && ok "notario external list" || fail "notario external list"
"${C[@]}" -b "$CJ" "$U/external" | contains 'renew in the vendor portal' && "${C[@]}" -b "$CJ" "$U/external/$PXSHA" | contains '127.0.0.1:18445' \
  && "${C[@]}" -b "$CJ" "$U/endpoints" | contains 'href="/external"' \
  && ok "web: the inventory page, a detail page, and the link from Endpoints" || fail "external web pages"
"${C[@]}" "${AUTH[@]}" -d '{"muted": true}' "$U/api/v1/external/$VPNSHA/mute" | jq -e '.muted' >/dev/null
! "$SRV" --data-dir "$D" notify run --dry-run | contains 'external certificate' && ok "a muted certificate is left out of notifications" || fail "external mute"
curl -fsS -H "Authorization: Bearer e2e-metrics-token" "http://127.0.0.1:$MET/metrics" | contains '^notario_external_certificates_expiring{days="7"} 0$' \
  && ok "metrics: external certificates expiring (muted ones not counted)" || fail "external metrics"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$W/nas.key" -out "$W/nas.pem" -subj "/CN=nas" -days 200 -addext subjectAltName=DNS:nas2.lan 2>/dev/null
"$NOTARIO" external import "$W/nas.pem" --note "NAS GUI" | contains 'Tracking CN=nas' && ok "notario external import" || fail "notario external import"
[ "$(code "${AUTH[@]}" -X DELETE "$U/api/v1/external/$VPNSHA")" = 204 ] && [ "$(code "${AUTH[@]}" "$U/api/v1/external/$VPNSHA")" = 404 ] \
  && [ "$("${C[@]}" "${AUTH[@]}" "$U/api/v1/audit?action=external." | jq '[.[].action] | (index("external.import") != null) and (index("external.mute") != null) and (index("external.delete") != null)')" = true ] \
  && ok "delete, and import, mute and delete are audited" || fail "external delete or audit"

# 22. Tamper-evident audit log: the hash chain, checkpoints timestamped by the TSA, tampering found
sq() { python3 -I -c 'import sqlite3,sys; c=sqlite3.connect(sys.argv[1], timeout=10); r=c.execute(sys.argv[2], sys.argv[3:]).fetchall(); c.commit(); print("\n".join("|".join(str(x) for x in row) for row in r))' "$D/notario.db" "$@"; }
[ "$(sq 'SELECT COUNT(*) FROM audit_events WHERE hash IS NULL')" = 0 ] && [ "$(sq 'SELECT COUNT(*) FROM audit_events')" -gt 100 ] \
  && ok "every audit event is in the hash chain" || fail "unhashed audit events"
"$SRV" --data-dir "$D" audit checkpoint > "$W/cp.txt" && contains 'timestamped' < "$W/cp.txt" \
  && [ -n "$(sq 'SELECT id FROM audit_checkpoints WHERE tst IS NOT NULL LIMIT 1')" ] \
  && ok "audit checkpoint: the head of the chain, timestamped by this server's TSA" || fail "audit checkpoint $(cat "$W/cp.txt")"
"$SRV" --data-dir "$D" audit verify > "$W/av1.txt" && contains '^Audit log intact: [0-9]* events up to #[0-9]*, [0-9]* checkpoints ([0-9]* timestamped)' < "$W/av1.txt" \
  && ok "audit verify: the chain and the checkpoint verify" || fail "audit verify $(cat "$W/av1.txt")"
"${C[@]}" -b "$CJ" "$U/audit" | contains 'chain intact' && curl -fsS -H "Authorization: Bearer e2e-metrics-token" "http://127.0.0.1:$MET/metrics" | contains '^notario_audit_chain_ok 1$' \
  && "${C[@]}" "${AUTH[@]}" "$U/api/v1/audit?action=audit.checkpoint" | jq -e '.[0].detail.timestamped == true' >/dev/null \
  && ok "the Audit page and the metrics show the result; audit.checkpoint is an audit event (forwarded to the SIEM)" || fail "audit chain status"
# Someone with the database edits an old event: the chain no longer matches from there.
VID=$(sq "SELECT id FROM audit_events WHERE action = 'cert.revoke' ORDER BY id LIMIT 1")
VACTOR=$(sq "SELECT actor FROM audit_events WHERE id = ?" "$VID")
sq "UPDATE audit_events SET actor = 'web:mallory' WHERE id = ?" "$VID" >/dev/null
! "$SRV" --data-dir "$D" audit verify > "$W/av2.txt" 2>&1 && contains "event #$VID (cert.revoke) does not match the chain" < "$W/av2.txt" \
  && ok "audit verify finds an edited event" || fail "audit verify after an edit $(cat "$W/av2.txt")"
"${C[@]}" -b "$CJ" "$U/audit" | contains 'chain broken' && curl -fsS -H "Authorization: Bearer e2e-metrics-token" "http://127.0.0.1:$MET/metrics" | contains '^notario_audit_chain_ok 0$' \
  && ok "a broken chain shows on the Audit page and in the metrics" || fail "broken chain status"
sq "UPDATE audit_events SET actor = ? WHERE id = ?" "$VACTOR" "$VID" >/dev/null
"$SRV" --data-dir "$D" audit verify >/dev/null && ok "restoring the event makes the chain verify again" || fail "audit verify after restoring"
# Or cuts off the newest events: the checkpoint still names them.
"$SRV" --data-dir "$D" audit checkpoint >/dev/null
CPID=$(sq 'SELECT MAX(last_event_id) FROM audit_checkpoints')
sq "DELETE FROM audit_events WHERE id >= ?" "$CPID" >/dev/null
# (If the running server writes an event meanwhile, it takes the deleted id, and the checkpoint
# finds a different event there instead.)
! "$SRV" --data-dir "$D" audit verify > "$W/av3.txt" 2>&1 && contains -E 'events were deleted|is not the event it timestamped' < "$W/av3.txt" \
  && ok "audit verify finds events deleted from the end (by the checkpoint)" || fail "audit verify after a cut $(cat "$W/av3.txt")"

echo
echo "$pass checks passed. Work dir: $W  (server log: $W/server.log)"
