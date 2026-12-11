#!/usr/bin/env bash
# Screenshots of the web UI for the docs, in light and dark mode.
# Usage: scripts/screenshots.sh [OUT]     (default docs/images)
#
# Starts a throwaway server in /dev/shm with made-up data (.lan names, users alice, bob and
# carol), then captures every page with Playwright in a pinned Docker image
# (scripts/screenshots.py). Needs cargo, curl, jq, openssl, ssh-keygen and docker; optipng
# shrinks the PNGs when it is installed. Nothing from a real installation is used.
set -euo pipefail
cd "$(dirname "$0")/.."
REPO=$(pwd)
OUT=${1:-docs/images}
PLAYWRIGHT=1.65.2
BASE=mcr.microsoft.com/playwright/python:v$PLAYWRIGHT-noble   # browsers, but not the Python package
IMAGE=notario-screenshots:$PLAYWRIGHT
for t in cargo curl jq openssl ssh-keygen docker; do
  command -v "$t" >/dev/null || { echo "screenshots.sh needs $t" >&2; exit 1; }
done
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)

W=$(mktemp -d /dev/shm/notario-shots.XXXXXX)
PIDS=()
cleanup() {
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$W"
}
trap cleanup EXIT
log() { printf '== %s\n' "$*"; }

HTTP=28080 HTTPS=28443
export NOTARIO_ROOT_PASSPHRASE="demo root passphrase"

log "building"
cargo build -q --workspace
BIN=$(cargo metadata --format-version 1 --no-deps | jq -r .target_directory)/debug
NOTARIO="$BIN/notario" SRV="$BIN/notario-server"
mkdir -p "$W/downloads" && cp "$NOTARIO" "$W/downloads/notario-linux-x86_64"
export NOTARIO_DOWNLOADS_DIR="$W/downloads"
D="$W/data"

log "bootstrapping a demo CA in $W"
# The server CLI logs every audit event to stderr; keep it in a file unless a command fails.
S() { "$SRV" --data-dir "$D" "$@" 2>"$W/cli.err" || { cat "$W/cli.err" >&2; return 1; }; }
"$NOTARIO" root init --dir "$W/root" --cn "Homelab Root CA" --org Homelab >/dev/null
S init --hostname ca.lan --extra-name 127.0.0.1 \
  --http-listen 127.0.0.1:$HTTP --https-listen 127.0.0.1:$HTTPS >/dev/null
"$NOTARIO" root sign-intermediate --dir "$W/root" --csr "$D/intermediate.csr" --out "$W/intermediate.crt" >/dev/null
S import-intermediate --cert "$W/intermediate.crt" --root "$W/root/root.crt" >/dev/null
# Pages show the URLs of a normal install (ports 80 and 443), and only endpoints added below
# are scanned.
sed -i '1i http_url = "http://ca.lan"\nhttps_url = "https://ca.lan"' "$D/config.toml"
sed -i '/^\[scanner\]/,/^\[/ s/^enabled = true$/enabled = false/' "$D/config.toml"
grep -q '^https_url = "https://ca.lan"' "$D/config.toml" || { echo "config edit failed" >&2; exit 1; }

echo "demo-admin-password" | S user set-password admin --password-stdin >/dev/null
TOKEN=$(S token ansible)
S token k8s-cert-manager --scope read,issue --names '*.k8s.lan' --profile tls-server --max-days 90 --expires 90d >/dev/null
S eab traefik >/dev/null

S team create payments --names '*.payments.lan,10.20.0.0/16' --profile tls-server --max-days 90 >/dev/null
S team create platform --names '*.k8s.lan,*.infra.lan' >/dev/null
for u in alice:alice-demo-password bob:bob-demo-password carol:carol-demo-password; do
  echo "${u#*:}" | S user add "${u%%:*}" --password-stdin >/dev/null
done
S team add-member payments alice --role admin >/dev/null
S team add-member payments bob --role viewer >/dev/null
S team add-member platform carol --role admin >/dev/null
S team add-member platform alice --role operator >/dev/null
S team update payments --ssh-principals deploy >/dev/null
S team notify payments --email ops@payments.lan \
  --webhook https://hooks.slack.com/services/T0000/B0000/demo --kind slack >/dev/null
HOSTTOK=$(S token web-hosts --team payments --scope ssh-host --expires 30d)
S eab payments-traefik --team payments >/dev/null
# The timestamp authority (audit checkpoints) and the OCSP responder (AIA, stapling).
S tsa init >/dev/null
S ocsp init >/dev/null

"$SRV" --data-dir "$D" serve > "$W/server.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 300); do curl -fsS "http://127.0.0.1:$HTTP/health" >/dev/null 2>&1 && break; sleep 0.2; done
curl -fsS "http://127.0.0.1:$HTTP/health" >/dev/null || { cat "$W/server.log" >&2; exit 1; }

C=(curl -fsS --cacert "$W/root/root.crt" --resolve "ca.lan:$HTTPS:127.0.0.1")
U="https://ca.lan:$HTTPS"
AUTH=(-H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json')
issue() { "${C[@]}" "${AUTH[@]}" -d "$1" "$U/api/v1/certificates"; }
serial() { jq -r .certificate.serial; }

log "certificates"
issue '{"common_name":"wiki.lan","sans":["10.0.0.5","wiki.internal"],"days":365}' >/dev/null
issue '{"common_name":"nas.lan","sans":["10.0.0.20"],"days":7}' >/dev/null
issue '{"common_name":"proxmox.lan","sans":["10.0.0.2"],"days":200}' >/dev/null
issue '{"common_name":"opnsense.lan","sans":["10.0.0.1"],"days":300}' >/dev/null
issue '{"common_name":"db.payments.lan","days":20}' >/dev/null
issue '{"common_name":"api.payments.lan","sans":["10.20.0.10"],"days":90}' >/dev/null
issue '{"common_name":"ingress.k8s.lan","sans":["*.apps.k8s.lan"],"days":90}' >/dev/null
issue '{"profile":"tls-client","common_name":"backup-agent","days":365}' >/dev/null
CS=$(issue '{"profile":"code-signing","common_name":"Homelab Code Signing","organization":"Homelab"}' | serial)
OLD=$(issue '{"common_name":"printer.lan","sans":["10.0.0.30"],"days":30}' | serial)
"${C[@]}" "${AUTH[@]}" -X POST -d '{"reason":"superseded"}' "$U/api/v1/certificates/$OLD/revoke" >/dev/null
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$W/git.key" -subj "/CN=git.lan" \
  -addext "subjectAltName=DNS:git.lan,DNS:www.git.lan" -out "$W/git.csr" 2>/dev/null
jq -n --rawfile csr "$W/git.csr" '{profile:"tls-server", csr:$csr}' | "${C[@]}" "${AUTH[@]}" -d @- "$U/api/v1/certificates" >/dev/null

# Web sessions; csrf() reads the form token from Settings.
pwlogin() { "${C[@]}" -c "$1" -o /dev/null -d "username=$2&password=$3&next=/" "$U/login"; }
csrf() { "${C[@]}" -b "$1" "$U/settings" | grep -o 'name="csrf" value="[^"]*"' | head -1 | cut -d'"' -f4; }
pwlogin "$W/admin.jar" admin demo-admin-password
pwlogin "$W/alice.jar" alice alice-demo-password
pwlogin "$W/bob.jar" bob bob-demo-password
"${C[@]}" -b "$W/alice.jar" -o /dev/null --data-urlencode "csrf=$(csrf "$W/alice.jar")" \
  -d "profile=tls-server&mode=generate&common_name=checkout.payments.lan" "$U/certs/new"

log "endpoints"
# Loopback addresses stand in for hosts: one serving the current certificate, one an older
# one that was renewed since, one another CA's certificate, and one name that doesn't resolve.
grafana=$(issue '{"common_name":"grafana.infra.lan","sans":["127.0.0.2"],"days":180}')
jq -r .certificate_pem <<<"$grafana" > "$W/grafana.pem"; jq -r .private_key <<<"$grafana" > "$W/grafana.key"
GRAFANA=$(serial <<<"$grafana")
registry=$(issue '{"common_name":"registry.k8s.lan","sans":["127.0.0.3"],"days":90}')
jq -r .certificate_pem <<<"$registry" > "$W/registry.pem"; jq -r .private_key <<<"$registry" > "$W/registry.key"
"${C[@]}" "${AUTH[@]}" -X POST -d '{}' "$U/api/v1/certificates/$(serial <<<"$registry")/renew" >/dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$W/vendor.key" -out "$W/vendor.pem" \
  -subj "/CN=switch.lan" -addext "subjectAltName=IP:127.0.0.4" -days 3650 2>/dev/null
serve_tls() {
  openssl s_server -accept "$1:8443" -cert "$2" -key "$3" "${@:4}" -www -quiet >/dev/null 2>&1 &
  PIDS+=($!)
}
# grafana staples an OCSP response.
openssl ocsp -issuer "$W/intermediate.crt" -cert "$W/grafana.pem" -url "http://127.0.0.1:$HTTP/ocsp" \
  -respout "$W/grafana.ocsp" -noverify >/dev/null 2>&1
serve_tls 127.0.0.2 "$W/grafana.pem" "$W/grafana.key" -cert_chain "$W/intermediate.crt" -status_file "$W/grafana.ocsp"
serve_tls 127.0.0.3 "$W/registry.pem" "$W/registry.key" -cert_chain "$W/intermediate.crt"
serve_tls 127.0.0.4 "$W/vendor.pem" "$W/vendor.key"
sleep 0.5
X=$(csrf "$W/admin.jar")
for ep in 127.0.0.2:8443 127.0.0.3:8443 127.0.0.4:8443 switch-core.lan:443; do
  "${C[@]}" -b "$W/admin.jar" -o /dev/null --data-urlencode "csrf=$X" -d "host=${ep%:*}&port=${ep##*:}" "$U/endpoints"
done
for id in $("${C[@]}" "${AUTH[@]}" "$U/api/v1/endpoints" | jq -r '.[].id'); do
  "${C[@]}" -b "$W/admin.jar" -o /dev/null --data-urlencode "csrf=$X" -X POST "$U/endpoints/$id/scan"
done

log "certificates from other CAs"
# switch.lan above is found by the scanner; these are pasted in: a VPN appliance's certificate
# that expires soon, and a payments certificate from another CA (a team sees it), muted.
selfsigned() {
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /dev/null -out "$W/$1.pem" \
    -subj "/CN=$2/O=$3" -addext "subjectAltName=DNS:$2" -days "$4" 2>/dev/null
}
selfsigned vpn vpn.lan "Firewall Vendor" 12
selfsigned pos pos.payments.lan "Card Terminal Co" 200
xadd() { jq -n --rawfile pem "$W/$1.pem" --arg note "$2" '{pem:$pem, note:$note}' | "${C[@]}" "${AUTH[@]}" -d @- "$U/api/v1/external"; }
xadd vpn "OPNsense web GUI; renew in the appliance" >/dev/null
POS=$(xadd pos "Vendor-managed terminal gateway" | jq -r .sha256)
"${C[@]}" "${AUTH[@]}" -d '{"muted":true}' "$U/api/v1/external/$POS/mute" >/dev/null
EXT=$("${C[@]}" "${AUTH[@]}" "$U/api/v1/external" | jq -r '.[] | select(.subject | contains("switch.lan")) | .sha256')
[ -n "$EXT" ] || { echo "the scanner did not record switch.lan as external" >&2; exit 1; }

log "SSH certificates"
FP=$(openssl x509 -in "$W/root/root.crt" -noout -fingerprint -sha256 | cut -d= -f2)
# `notario login --web` in the background (config dir $1); sets DLPID and UC (the code).
devlogin() {
  HOSTNAME=laptop XDG_CONFIG_HOME="$1" "$NOTARIO" login --web --server "https://127.0.0.1:$HTTPS" --fingerprint "$FP" > "$1.out" 2>&1 &
  DLPID=$!
  PIDS+=($DLPID)
  for _ in $(seq 100); do grep -q 'expires in' "$1.out" 2>/dev/null && break; sleep 0.1; done
  UC=$(grep -o 'shows the code [B-Z]\{4\}-[B-Z]\{4\}' "$1.out" | awk '{print $4}')
  [ -n "$UC" ] || { cat "$1.out" >&2; exit 1; }
}
approve() { "${C[@]}" -b "$1" -o /dev/null --data-urlencode "csrf=$(csrf "$1")" --data-urlencode "code=$2" "$U/device/approve"; }
session() { sed -n 's/^token = "\(.*\)"$/\1/p' "$1/notario/config.toml"; }
sshreq() { jq -n --rawfile k "$1" --argjson extra "${2:-null}" '{public_key:$k} + ($extra // {})'; }
K="$W/ssh" && mkdir -p "$K"
ssh-keygen -q -t ed25519 -N '' -C alice@laptop -f "$K/alice"
ssh-keygen -q -t ecdsa -N '' -C bob@desktop -f "$K/bob"
ssh-keygen -q -t ed25519 -N '' -C root@web1 -f "$K/web1"
devlogin "$W/cli-alice"; approve "$W/alice.jar" "$UC"; wait "$DLPID"
devlogin "$W/cli-bob"; approve "$W/bob.jar" "$UC"; wait "$DLPID"
AT=(-H "Authorization: Bearer $(session "$W/cli-alice")" -H 'Content-Type: application/json')
BT=(-H "Authorization: Bearer $(session "$W/cli-bob")" -H 'Content-Type: application/json')
HT=(-H "Authorization: Bearer $HOSTTOK" -H 'Content-Type: application/json')
SSHCERT=$(sshreq "$K/alice.pub" | "${C[@]}" "${AT[@]}" -d @- "$U/api/v1/ssh/user" | jq -r .serial)
BOLD=$(sshreq "$K/bob.pub" | "${C[@]}" "${BT[@]}" -d @- "$U/api/v1/ssh/user" | jq -r .serial)
"${C[@]}" "${BT[@]}" -X POST -d '{}' "$U/api/v1/ssh/certs/$BOLD/revoke" >/dev/null
sshreq "$K/bob.pub" '{"hours":8}' | "${C[@]}" "${BT[@]}" -d @- "$U/api/v1/ssh/user" >/dev/null
sshreq "$K/web1.pub" '{"names":["web1.payments.lan"]}' | "${C[@]}" "${HT[@]}" -d @- "$U/api/v1/ssh/host" >/dev/null

# A login waiting for approval, for the /device page.
devlogin "$W/cli-pending"

# An audit checkpoint timestamped by the TSA, then a verification for the Audit page badge.
S audit checkpoint >/dev/null
S audit verify >/dev/null

TEAM=$("${C[@]}" -b "$W/admin.jar" "$U/teams" | grep -o 'href="/teams/[0-9]*"' | head -1 | grep -o '[0-9]*')
jq -n --arg data "$D" --arg cert "$GRAFANA" --arg ssh "$SSHCERT" --arg team "$TEAM" --arg code "$UC" --arg ext "$EXT" \
  '{base:"https://ca.lan:'$HTTPS'", user:"admin", password:"demo-admin-password", data:$data, cert:$cert, ssh:$ssh, team:$team, code:$code, ext:$ext}' > "$W/shots.json"

log "capturing with $IMAGE"
docker image inspect "$IMAGE" >/dev/null 2>&1 || printf 'FROM %s\nRUN pip install --no-cache-dir --break-system-packages playwright==%s\n' "$BASE" "$PLAYWRIGHT" \
  | docker build -q -t "$IMAGE" - >/dev/null
docker run --rm --network host --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -v "$REPO/scripts/screenshots.py:/shots/screenshots.py:ro" -v "$W/shots.json:/shots/shots.json:ro" -v "$OUT:/out" \
  "$IMAGE" python3 -I /shots/screenshots.py /shots/shots.json /out

if command -v optipng >/dev/null; then
  log "optimising"
  optipng -quiet -o2 "$OUT"/*.png
else
  echo "warning: optipng not found; the PNGs are not optimised" >&2
fi
log "$(find "$OUT" -name '*.png' | wc -l) images in $OUT"
