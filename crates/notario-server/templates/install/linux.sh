#!/bin/sh
# Notario: install (or remove) the homelab root CA on Linux, and optionally the notario CLI and
# SSH certificate trust.
#
#   curl -fsSL {{ v.http_base }}/install/linux.sh | sudo sh                    # trust the root CA
#   curl -fsSL {{ v.http_base }}/install/linux.sh | sudo sh -s -- OPTIONS...
#
#   --cli                     also install the notario CLI (/usr/local/bin/notario)
#   --ssh-server              sshd trusts SSH user certificates; the revocation list is refreshed
#   --ssh-host-token TOKEN    get host certificates for this server and renew them (implies --cli;
#                             a token with the ssh-host scope for the names)
#   --ssh-host-names a,b      names for the host certificate (default: hostname -f)
#   --ssh-client              ssh trusts host certificates (/etc/ssh/ssh_known_hosts)
#   --uninstall               remove the root CA; with the flags above, those pieces too
#                             (--ssh-server removes everything sshd-related)
#
# Root CA:  {{ v.root_name }}
# SHA-256:  {{ v.root_sha256 }}
# SSH user CA: {{ v.ssh_user_fp }}
# SSH host CA: {{ v.ssh_host_fp }}
set -eu

CA_URL="{{ v.http_base }}"
HTTPS_URL="{{ v.https_base }}"
ROOT_SHA256="{{ v.root_sha256_plain }}"
NAME="notario-root"
NICK="{{ v.root_name }}"
SSH_USER_FP="{{ v.ssh_user_fp }}"
SSH_HOST_FP="{{ v.ssh_host_fp }}"
ACTION=install
CLI=no
CLI_PATH=/usr/local/bin/notario
SSH_SERVER=no
SSH_CLIENT=no
HOST_TOKEN=""
HOST_NAMES=""

# Files the SSH options manage.
ETC_DIR=/etc/notario
LIB_DIR=/usr/local/lib/notario
DROPIN_DIR=/etc/ssh/sshd_config.d
USERS_CONF="$DROPIN_DIR/50-notario-users.conf"
HOST_CONF="$DROPIN_DIR/50-notario-host.conf"
USER_CA=/etc/ssh/notario_user_ca.pub
KRL=/etc/ssh/notario.krl
KNOWN_HOSTS=/etc/ssh/ssh_known_hosts

log() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33mwarning:\033[0m %s\n' "$*" >&2; }
die() { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    -u|--uninstall) ACTION=uninstall ;;
    --cli) CLI=yes ;;
    --ssh-server) SSH_SERVER=yes ;;
    --ssh-client) SSH_CLIENT=yes ;;
    --ssh-host-token) [ $# -ge 2 ] || die "--ssh-host-token needs a token"; HOST_TOKEN=$2; shift ;;
    --ssh-host-token=*) HOST_TOKEN=${1#*=} ;;
    --ssh-host-names) [ $# -ge 2 ] || die "--ssh-host-names needs names"; HOST_NAMES=$2; shift ;;
    --ssh-host-names=*) HOST_NAMES=${1#*=} ;;
    -h|--help) sed -n '2,22p' "$0" 2>/dev/null || true; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

if [ -n "$HOST_TOKEN" ]; then
  # Checked here because the token and names end up in files and generated scripts.
  case "$HOST_TOKEN" in *[!A-Za-z0-9_-]*) die "--ssh-host-token: not a notario token" ;; esac
  CLI=yes
fi
case "$HOST_NAMES" in *[!A-Za-z0-9.,:*_-]*) die "--ssh-host-names: use names like web1.lan,10.0.0.5 (comma-separated)" ;; esac
if [ "$ACTION" = install ]; then
  if [ "$SSH_SERVER" = yes ] || [ -n "$HOST_TOKEN" ]; then
    case "$SSH_USER_FP$SSH_HOST_FP" in *"not set up"*) die "the server has no SSH CAs yet (run 'notario-server ssh init' on it)" ;; esac
  fi
  if [ "$SSH_CLIENT" = yes ]; then
    case "$SSH_HOST_FP" in *"not set up"*) die "the server has no SSH host CA yet (run 'notario-server ssh init' on it)" ;; esac
  fi
fi

[ "$(id -u)" -eq 0 ] || die "run as root (pipe into 'sudo sh')"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM

# fetch URL FILE [CA_FILE]: with CA_FILE, HTTPS is verified against that root only.
fetch() {
  if command -v curl >/dev/null 2>&1; then curl -fsSL ${3:+--cacert "$3"} "$1" -o "$2"
  elif command -v wget >/dev/null 2>&1; then wget -q ${3:+--ca-certificate="$3"} -O "$2" "$1"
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

# --- the notario CLI -----------------------------------------------------------------------
install_cli() {
  case "$(uname -m)" in
    x86_64|amd64) arch=x86_64 ;;
    aarch64|arm64) arch=aarch64 ;;
    *) die "no notario build for $(uname -m); build it with 'cargo install' instead" ;;
  esac
  url="$HTTPS_URL/downloads/notario-linux-$arch"
  log "downloading the notario CLI from $url"
  # Over HTTPS, checked against the root verified above (not the system store).
  fetch "$url" "$TMP/notario" "$TMP/root.crt" \
    || die "could not download $url (does this server offer a linux-$arch build? see $CA_URL/install)"
  [ "$(head -c 4 "$TMP/notario" | od -An -c | tr -d ' ')" = '177ELF' ] || die "$url is not a Linux executable. NOT installing."
  install -D -m 0755 "$TMP/notario" "$CLI_PATH"
  if "$CLI_PATH" --version >/dev/null 2>&1; then
    log "installed $CLI_PATH ($("$CLI_PATH" --version))"
  else
    warn "installed $CLI_PATH, but it does not run here (it needs glibc; on Alpine or older systems build it with 'cargo install')"
  fi
  log "next, as your own user: notario login --server $HTTPS_URL --web --fingerprint $ROOT_SHA256"
}

# --- SSH ---------------------------------------------------------------------------------
SSHD=$(command -v sshd 2>/dev/null || echo /usr/sbin/sshd)

need_sshd() {
  [ -x "$SSHD" ] || die "sshd not found: install openssh-server first"
  grep -Eiq '^[[:space:]]*Include[[:space:]]+.*sshd_config\.d/' /etc/ssh/sshd_config 2>/dev/null \
    || die "/etc/ssh/sshd_config has no 'Include /etc/ssh/sshd_config.d/*.conf' line: add it at the top (this script never edits sshd_config itself)"
  mkdir -p "$DROPIN_DIR"
}

# SHA256:… of the public key in FILE (first line, "<type> <base64> …").
ssh_fp() {
  if command -v ssh-keygen >/dev/null 2>&1; then
    ssh-keygen -lf "$1" | awk '{print $2}'
  elif command -v openssl >/dev/null 2>&1; then
    printf 'SHA256:%s\n' "$(awk 'NR==1 {print $2}' "$1" | base64 -d | openssl dgst -sha256 -binary | base64 | tr -d '=\n')"
  else
    die "need ssh-keygen or openssl to check the SSH CA fingerprint"
  fi
}

check_ssh_fp() { # FILE EXPECTED WHAT
  got=$(ssh_fp "$1")
  [ "$got" = "$2" ] || die "$3 fingerprint mismatch: got $got, expected $2. NOT installing."
}

# The verified root, for the timers (they run after a root --uninstall too).
install_root_copy() {
  mkdir -p "$ETC_DIR"
  install -m 0644 "$TMP/root.crt" "$ETC_DIR/root.crt"
}

write_reload_script() {
  mkdir -p "$LIB_DIR"
  cat > "$LIB_DIR/reload-sshd" <<'EOF'
#!/bin/sh
# Managed by notario linux.sh: check sshd's configuration, then reload sshd if it runs.
set -eu
SSHD=$(command -v sshd 2>/dev/null || echo /usr/sbin/sshd)
"$SSHD" -t
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  systemctl try-reload-or-restart sshd.service 2>/dev/null || systemctl try-reload-or-restart ssh.service
elif command -v rc-service >/dev/null 2>&1; then
  rc-service sshd reload
elif [ -s /run/sshd.pid ]; then
  kill -HUP "$(cat /run/sshd.pid)"
elif [ -s /var/run/sshd.pid ]; then
  kill -HUP "$(cat /var/run/sshd.pid)"
else
  echo "notario: reload sshd yourself (no systemd, OpenRC or sshd pid file found)" >&2
fi
EOF
  chmod 0755 "$LIB_DIR/reload-sshd"
}

# schedule NAME DESCRIPTION ONCALENDAR CRON COMMAND
schedule() {
  if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    printf '[Unit]\nDescription=%s\nWants=network-online.target\nAfter=network-online.target\n\n[Service]\nType=oneshot\nExecStart=%s\n' \
      "$2" "$5" > "/etc/systemd/system/$1.service"
    printf '[Unit]\nDescription=%s\n\n[Timer]\nOnCalendar=%s\nRandomizedDelaySec=300\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n' \
      "$2" "$3" > "/etc/systemd/system/$1.timer"
    systemctl daemon-reload
    systemctl enable --now "$1.timer" >/dev/null 2>&1 || warn "could not start $1.timer"
    log "timer $1.timer: $2"
  elif [ -d /etc/cron.d ]; then
    printf '# Managed by notario linux.sh: %s\n%s root %s\n' "$2" "$4" "$5" > "/etc/cron.d/$1"
    log "cron job /etc/cron.d/$1: $2"
  else
    warn "no systemd and no cron: run $5 periodically yourself ($2)"
  fi
}

unschedule() {
  if [ -f "/etc/systemd/system/$1.timer" ]; then
    systemctl disable --now "$1.timer" >/dev/null 2>&1 || true
    rm -f "/etc/systemd/system/$1.timer" "/etc/systemd/system/$1.service"
    systemctl daemon-reload 2>/dev/null || true
  fi
  rm -f "/etc/cron.d/$1"
}

ssh_server_install() {
  need_sshd
  install_root_copy
  log "downloading the SSH user CA"
  fetch "$HTTPS_URL/ssh/user_ca.pub" "$TMP/user_ca.pub" "$TMP/root.crt"
  check_ssh_fp "$TMP/user_ca.pub" "$SSH_USER_FP" "SSH user CA"
  install -m 0644 "$TMP/user_ca.pub" "$USER_CA"
  mkdir -p "$LIB_DIR"
  cat > "$LIB_DIR/refresh-krl" <<EOF
#!/bin/sh
# Managed by notario linux.sh: refresh sshd's list of revoked certificates (RevokedKeys).
# A failed or invalid download keeps the old file: a missing file would refuse every key.
set -eu
URL="\${NOTARIO_KRL_URL:-$HTTPS_URL/ssh/krl}"
NEW="$KRL.notario-tmp"
trap 'rm -f "\$NEW"' EXIT
if command -v curl >/dev/null 2>&1; then
  curl -fsS --max-time 60 --cacert $ETC_DIR/root.crt "\$URL" -o "\$NEW"
else
  wget -q -T 60 --ca-certificate=$ETC_DIR/root.crt -O "\$NEW" "\$URL"
fi
rc=0
ssh-keygen -Q -f "\$NEW" $USER_CA >/dev/null 2>&1 || rc=\$?
if [ ! -s "\$NEW" ] || [ "\$rc" -gt 1 ]; then
  echo "notario: \$URL did not return a valid KRL; keeping $KRL" >&2
  exit 1
fi
chmod 0644 "\$NEW"
mv -f "\$NEW" $KRL
EOF
  chmod 0755 "$LIB_DIR/refresh-krl"
  write_reload_script
  # The KRL must exist before sshd points at it: a missing RevokedKeys file refuses every key.
  log "downloading the revocation list"
  "$LIB_DIR/refresh-krl" || die "could not download the revocation list; sshd is unchanged"
  printf '# Managed by notario linux.sh: trust SSH user certificates from %s\nTrustedUserCAKeys %s\nRevokedKeys %s\n' \
    "$CA_URL" "$USER_CA" "$KRL" > "$USERS_CONF"
  if ! "$SSHD" -t; then
    rm -f "$USERS_CONF"
    die "sshd -t failed with $USERS_CONF; removed it, sshd is unchanged"
  fi
  for kv in "trustedusercakeys $USER_CA" "revokedkeys $KRL"; do
    "$SSHD" -T 2>/dev/null | grep -qix "$kv" || warn "sshd does not use '$kv': an earlier setting in sshd_config wins; check 'sshd -T'"
  done
  schedule notario-krl "refresh the SSH revocation list from notario" "*:0/15" "*/15 * * * *" "$LIB_DIR/refresh-krl"
  "$LIB_DIR/reload-sshd" || warn "could not reload sshd: restart it yourself"
  log "sshd trusts SSH user certificates from notario (logins as a certificate's principals)"
}

ssh_host_install() {
  need_sshd
  "$CLI_PATH" --version >/dev/null 2>&1 || die "the notario CLI does not run on this system; --ssh-host-token needs it"
  install_root_copy
  names=${HOST_NAMES:-$(hostname -f 2>/dev/null || hostname)}
  name_args=""
  for n in $(printf '%s' "$names" | tr ',' ' '); do name_args="$name_args --name $n"; done
  [ -n "$name_args" ] || die "no host names: pass --ssh-host-names"
  (umask 077; printf '%s\n' "$HOST_TOKEN" > "$ETC_DIR/host-token")
  write_reload_script
  cat > "$LIB_DIR/renew-host-cert" <<EOF
#!/bin/sh
# Managed by notario linux.sh: renew this host's SSH certificates (when a third of their
# lifetime is left) and reload sshd when one changed.
set -eu
export NOTARIO_URL="$HTTPS_URL" NOTARIO_CA_FILE=$ETC_DIR/root.crt
before=\$(cat /etc/ssh/ssh_host_*_key-cert.pub 2>/dev/null | cksum)
$CLI_PATH ssh host-cert --renew --token-file $ETC_DIR/host-token$name_args
after=\$(cat /etc/ssh/ssh_host_*_key-cert.pub 2>/dev/null | cksum)
[ "\$before" = "\$after" ] || $LIB_DIR/reload-sshd
EOF
  chmod 0755 "$LIB_DIR/renew-host-cert"
  log "requesting host certificates for: $names"
  # shellcheck disable=SC2086
  NOTARIO_URL="$HTTPS_URL" NOTARIO_CA_FILE="$ETC_DIR/root.crt" \
    "$CLI_PATH" ssh host-cert --token-file "$ETC_DIR/host-token" $name_args \
    || die "the host certificate request failed (does the token have the ssh-host scope for these names?)"
  printf '# Managed by notario linux.sh: present the host certificates signed by %s\n' "$CA_URL" > "$TMP/host.conf"
  for k in ed25519 ecdsa rsa; do
    c="/etc/ssh/ssh_host_${k}_key-cert.pub"
    [ -f "$c" ] && [ -f "/etc/ssh/ssh_host_${k}_key" ] && printf 'HostCertificate %s\n' "$c" >> "$TMP/host.conf"
  done
  install -m 0644 "$TMP/host.conf" "$HOST_CONF"
  if ! "$SSHD" -t; then
    rm -f "$HOST_CONF"
    die "sshd -t failed with $HOST_CONF; removed it, sshd is unchanged"
  fi
  schedule notario-host-cert "renew this host's SSH certificates from notario" "daily" "17 4 * * *" "$LIB_DIR/renew-host-cert"
  "$LIB_DIR/reload-sshd" || warn "could not reload sshd: restart it yourself"
  log "sshd presents host certificates for: $names"
}

ssh_client_install() {
  log "downloading the SSH host CA (known_hosts line)"
  fetch "$HTTPS_URL/ssh/known_hosts" "$TMP/known_hosts" "$TMP/root.crt"
  line=$(grep -m1 '^@cert-authority ' "$TMP/known_hosts") || die "the server sent no @cert-authority line"
  printf '%s\n' "$line" | awk '{print $3" "$4}' > "$TMP/host_ca.pub"
  check_ssh_fp "$TMP/host_ca.pub" "$SSH_HOST_FP" "SSH host CA"
  known_hosts_remove
  printf '# BEGIN notario\n%s\n# END notario\n' "$line" >> "$KNOWN_HOSTS"
  chmod 0644 "$KNOWN_HOSTS"
  log "ssh trusts host certificates from notario for: $(printf '%s' "$line" | awk '{print $2}')"
}

known_hosts_remove() {
  [ -f "$KNOWN_HOSTS" ] || return 0
  awk '/^# BEGIN notario$/ {skip=1; next} /^# END notario$/ {skip=0; next} !skip' "$KNOWN_HOSTS" > "$TMP/kh.new"
  cat "$TMP/kh.new" > "$KNOWN_HOSTS"
}

ssh_server_uninstall() {
  unschedule notario-krl
  unschedule notario-host-cert
  # Drop the configuration first, so sshd never points at a file that is gone.
  if [ -f "$USERS_CONF" ] || [ -f "$HOST_CONF" ]; then
    rm -f "$USERS_CONF" "$HOST_CONF"
    if [ -x "$LIB_DIR/reload-sshd" ]; then
      "$LIB_DIR/reload-sshd" || warn "could not reload sshd: restart it yourself"
    fi
  fi
  rm -f "$USER_CA" "$KRL" "$ETC_DIR/host-token" "$ETC_DIR/root.crt" \
    "$LIB_DIR/refresh-krl" "$LIB_DIR/renew-host-cert" "$LIB_DIR/reload-sshd"
  rmdir "$LIB_DIR" "$ETC_DIR" 2>/dev/null || true
  log "removed notario's sshd configuration (host certificate files and authorized_keys are untouched)"
}

if [ "$ACTION" = uninstall ]; then
  if [ "$CLI" = yes ] && [ -e "$CLI_PATH" ]; then
    rm -f "$CLI_PATH"
    log "removed $CLI_PATH (each user's ~/.config/notario is kept)"
  fi
  [ "$SSH_SERVER" = no ] || ssh_server_uninstall
  if [ "$SSH_CLIENT" = yes ]; then
    known_hosts_remove
    log "removed the notario block from $KNOWN_HOSTS"
  fi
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
[ "$CLI" = no ] || install_cli
[ "$SSH_CLIENT" = no ] || ssh_client_install
[ "$SSH_SERVER" = no ] || ssh_server_install
[ -z "$HOST_TOKEN" ] || ssh_host_install
