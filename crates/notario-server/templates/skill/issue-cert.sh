#!/bin/sh
# Issue a TLS certificate from the homelab CA ({{ v.https_base }}).
# Usage: issue-cert.sh NAME [MORE_NAMES_OR_IPS...] [--days N] [--profile P] [--key-type T] [--out DIR]
# Needs: curl, jq, and NOTARIO_TOKEN in the environment.
set -eu
NOTARIO_URL="${NOTARIO_URL:-{{ v.https_base }}}"
: "${NOTARIO_TOKEN:?set NOTARIO_TOKEN to an API token from $NOTARIO_URL/tokens}"
OUT=. DAYS=365 PROFILE=tls-server KEYTYPE=ecdsa-p256 NAMES=""
while [ $# -gt 0 ]; do
  case "$1" in
    --out) OUT=$2; shift 2 ;;
    --days) DAYS=$2; shift 2 ;;
    --profile) PROFILE=$2; shift 2 ;;
    --key-type) KEYTYPE=$2; shift 2 ;;
    -h|--help) sed -n '2,4p' "$0"; exit 0 ;;
    *) NAMES="$NAMES $1"; shift ;;
  esac
done
[ -n "$NAMES" ] || { echo "need at least one name" >&2; exit 1; }
set -- $NAMES
CN=$1
mkdir -p "$OUT"
BODY=$(jq -n --arg cn "$CN" --arg p "$PROFILE" --arg k "$KEYTYPE" --argjson d "$DAYS" \
  --argjson sans "$(printf '%s\n' "$@" | jq -R . | jq -s .)" \
  '{profile:$p, common_name:$cn, sans:$sans, days:$d, key_type:$k}')
RESP=$(curl -fsS -H "Authorization: Bearer $NOTARIO_TOKEN" -H 'Content-Type: application/json' -d "$BODY" "$NOTARIO_URL/api/v1/certificates")
umask 077
printf '%s' "$RESP" | jq -r .private_key > "$OUT/$CN.key"
umask 022
printf '%s' "$RESP" | jq -r .certificate_pem > "$OUT/$CN.crt"
printf '%s' "$RESP" | jq -r .fullchain_pem > "$OUT/$CN.fullchain.crt"
printf '%s' "$RESP" | jq -r .chain_pem > "$OUT/chain.crt"
printf '%s' "$RESP" | jq -r '"issued serial \(.certificate.serial), valid until \(.certificate.not_after)"'
echo "wrote $OUT/$CN.{key,crt,fullchain.crt} and $OUT/chain.crt"
