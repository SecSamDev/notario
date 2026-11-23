#!/bin/sh
# Notario: install (or remove) the homelab root CA on Linux.
#
#   curl -fsSL {{ v.http_base }}/install/linux.sh | sudo sh
#   curl -fsSL {{ v.http_base }}/install/linux.sh | sudo sh -s -- --uninstall
#
# Root CA:  {{ v.root_name }}
# SHA-256:  {{ v.root_sha256 }}
set -eu

CA_URL="{{ v.http_base }}"
ROOT_SHA256="{{ v.root_sha256_plain }}"
NAME="notario-root"
NICK="{{ v.root_name }}"
ACTION=install

for arg in "$@"; do
  case "$arg" in
    -u|--uninstall) ACTION=uninstall ;;
    -h|--help) sed -n '2,8p' "$0" 2>/dev/null || true; exit 0 ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done

log() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33mwarning:\033[0m %s\n' "$*" >&2; }
die() { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run as root (pipe into 'sudo sh')"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM

fetch() {
  if command -v curl >/dev/null 2>&1; then curl -fsSL "$1" -o "$2"
  elif command -v wget >/dev/null 2>&1; then wget -qO "$2" "$1"
  else die "need curl or wget"; fi
}

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
  elif command -v openssl >/dev/null 2>&1; then openssl dgst -sha256 -r "$1" | cut -d' ' -f1
  else die "need sha256sum or openssl"; fi
}

# --- pick the system trust store -------------------------------------------------------
if [ -d /etc/pki/trust/anchors ]; then                       # openSUSE / SLES
  ANCHOR_DIR=/etc/pki/trust/anchors; UPDATE="update-ca-certificates"
elif [ -d /etc/pki/ca-trust/source/anchors ]; then           # Fedora / RHEL / CentOS / Alma / Rocky
  ANCHOR_DIR=/etc/pki/ca-trust/source/anchors; UPDATE="update-ca-trust extract"
elif [ -d /etc/ca-certificates/trust-source/anchors ]; then  # Arch / Manjaro
  ANCHOR_DIR=/etc/ca-certificates/trust-source/anchors; UPDATE="update-ca-trust extract"
elif command -v update-ca-certificates >/dev/null 2>&1; then # Debian / Ubuntu / Mint / Alpine
  ANCHOR_DIR=/usr/local/share/ca-certificates; UPDATE="update-ca-certificates"
else
  die "unsupported distribution: no known CA trust store (install ca-certificates first)"
fi
ANCHOR="$ANCHOR_DIR/$NAME.crt"

# --- browsers with their own NSS databases ----------------------------------------------
nss_dbs() {
  for home in /root /home/*; do
    [ -d "$home" ] || continue
    [ -f "$home/.pki/nssdb/cert9.db" ] && echo "$home/.pki/nssdb"
    for p in "$home"/.mozilla/firefox/*/ "$home"/snap/firefox/common/.mozilla/firefox/*/ "$home"/.var/app/org.mozilla.firefox/.mozilla/firefox/*/; do
      [ -f "$p/cert9.db" ] && echo "${p%/}"
    done
  done
}

as_owner() {
  owner=$(stat -c %U "$1")
  if [ "$owner" = root ]; then shift; "$@"
  elif command -v runuser >/dev/null 2>&1; then shift; runuser -u "$owner" -- "$@"
  else shift; su -s /bin/sh "$owner" -c "$*"; fi
}

nss_update() {
  if ! command -v certutil >/dev/null 2>&1; then
    warn "certutil not found: Chrome/Chromium/Firefox profile stores not updated (install libnss3-tools or nss-tools and re-run)"
    return 0
  fi
  nss_dbs | while read -r db; do
    if [ "$ACTION" = install ]; then
      as_owner "$db" certutil -d "sql:$db" -A -t "C,," -n "$NICK" -i "$ANCHOR" && log "added to $db"
    else
      as_owner "$db" certutil -d "sql:$db" -D -n "$NICK" 2>/dev/null && log "removed from $db" || true
    fi
  done
}

FIREFOX_POLICY_DIRS="/etc/firefox/policies /usr/lib/firefox/distribution /usr/lib64/firefox/distribution"
firefox_policy() {
  for dir in $FIREFOX_POLICY_DIRS; do
    parent=$(dirname "$dir")
    [ -d "$parent" ] || continue
    f="$dir/policies.json"
    if [ "$ACTION" = install ]; then
      mkdir -p "$dir"
      if [ ! -f "$f" ]; then
        printf '{\n  "policies": {\n    "Certificates": {\n      "Install": ["%s"]\n    }\n  }\n}\n' "$ANCHOR" > "$f"
        log "Firefox policy written to $f"
      elif command -v jq >/dev/null 2>&1; then
        jq --arg c "$ANCHOR" '.policies.Certificates.Install = (((.policies.Certificates.Install // []) - [$c]) + [$c])' "$f" > "$TMP/p.json" && cat "$TMP/p.json" > "$f"
        log "Firefox policy updated in $f"
      else
        warn "$f exists and jq is missing: add \"$ANCHOR\" to policies.Certificates.Install yourself"
      fi
    elif [ -f "$f" ] && command -v jq >/dev/null 2>&1; then
      jq --arg c "$ANCHOR" 'if .policies.Certificates.Install then .policies.Certificates.Install -= [$c] else . end' "$f" > "$TMP/p.json" && cat "$TMP/p.json" > "$f"
    fi
  done
}

if [ "$ACTION" = uninstall ]; then
  log "removing $ANCHOR"
  nss_update
  firefox_policy
  rm -f "$ANCHOR"
  $UPDATE >/dev/null 2>&1 || $UPDATE
  log "done: the homelab root CA is no longer trusted"
  exit 0
fi

log "downloading root CA from $CA_URL"
fetch "$CA_URL/ca/root.crt" "$TMP/root.crt"
if command -v openssl >/dev/null 2>&1; then
  openssl x509 -in "$TMP/root.crt" -outform DER -out "$TMP/root.der"
else
  # Without openssl, compare the DER served alongside the PEM.
  fetch "$CA_URL/ca/root.der" "$TMP/root.der"
fi
GOT=$(sha256 "$TMP/root.der")
[ "$GOT" = "$ROOT_SHA256" ] || die "fingerprint mismatch: got $GOT, expected $ROOT_SHA256. NOT installing."
log "fingerprint OK ($ROOT_SHA256)"

install -m 0644 "$TMP/root.crt" "$ANCHOR"
log "installed $ANCHOR, running $UPDATE"
$UPDATE >/dev/null 2>&1 || $UPDATE
nss_update
firefox_policy
log "done: '$NICK' is trusted. Restart open browsers."
