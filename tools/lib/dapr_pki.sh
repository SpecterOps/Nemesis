#!/bin/bash
# The Dapr sidecars' identities under Docker Compose (infra/dapr/pki), so they authenticate each other with mTLS.
# Sourced by tools/nemesis-ctl.sh; the CLI port is projects/cli/nemesis_cli/ctl/daprpki.py and must behave the same.
#
# Sentry (compose.yaml) signs a sidecar's certificate only for the app ID its token names: each sidecar mounts its own
# token, so no container can get another app's certificate. Everything is made together, per deployment: a root and an
# issuer certificate (Sentry's CA), a token signing key that is used once and never written, its public key as a
# JWKS, and one token per app ID. It is all made again when a file is missing or the certificates expire within 30
# days; DAPR_TRUST_ANCHORS (the root certificate) changes then too, so compose recreates every sidecar.

# compose.yaml's --app-id values; the Scheduler's identity. Dapr's self-hosted defaults: namespace "default", trust
# domain "public" for apps and "localhost" for the control plane.
DAPR_PKI_APP_IDS=(web-api file-enrichment document-conversion titus-scanner dotnet-service decompiler-service alerting
  housekeeping gotenberg agents archive-worker folder-watcher)
DAPR_PKI_SCHEDULER_ID="spiffe://localhost/ns/default/dapr-scheduler"
DAPR_PKI_SENTRY_ID="spiffe://localhost/ns/default/dapr-sentry"
DAPR_PKI_RENEW_WITHIN_SECONDS=$((30 * 24 * 3600))

_dapr_pki_b64url() {
  openssl base64 -A | tr '+/' '-_' | tr -d '='
}

# STDIN's hex digits as bytes, base64url-encoded (no xxd: plain bash printf)
_dapr_pki_hex_b64url() {
  local hex escaped
  hex="$(tr -d '\n')"
  escaped="$(printf '%s' "$hex" | sed 's/../\\x&/g')"
  # shellcheck disable=SC2059  # the escapes are the point
  printf "$escaped" | _dapr_pki_b64url
}

# The token files and the SPIFFE ID each proves, one "name id" per line
_dapr_pki_tokens() {
  local app
  for app in "${DAPR_PKI_APP_IDS[@]}"; do
    printf '%s.token spiffe://public/ns/default/%s\n' "$app" "$app"
  done
  printf 'dapr-scheduler.token %s\n' "$DAPR_PKI_SCHEDULER_ID"
}

# True when DIR holds every file and its certificates last more than 30 days
_dapr_pki_current() {
  local dir=$1 name id
  for name in ca.crt issuer.crt issuer.key jwks.json; do
    [ -f "$dir/$name" ] || return 1
  done
  while read -r name id; do
    [ -f "$dir/$name" ] || return 1
  done < <(_dapr_pki_tokens)
  openssl x509 -in "$dir/ca.crt" -noout -checkend "$DAPR_PKI_RENEW_WITHIN_SECONDS" > /dev/null 2>&1 \
    && openssl x509 -in "$dir/issuer.crt" -noout -checkend "$DAPR_PKI_RENEW_WITHIN_SECONDS" > /dev/null 2>&1
}

# A CA certificate's openssl config (the same with OpenSSL and LibreSSL): $1 its organization, $2 its pathlen part
_dapr_pki_ca_config() {
  printf '%s\n' "[req]" "prompt = no" "distinguished_name = dn" "[dn]" "O = $1" \
    "[v3]" "basicConstraints = critical, CA:TRUE$2" "keyUsage = critical, digitalSignature, keyCertSign, cRLSign" \
    "subjectKeyIdentifier = hash" "authorityKeyIdentifier = keyid:always"
}

# Make every file of the PKI in DIR (empty, private)
_dapr_pki_build() {
  local dir=$1 work=$2 header claims name id kid=nemesis n e
  openssl ecparam -name prime256v1 -out "$work/ec.param" > /dev/null 2>&1 || return 1
  # Root: self-signed; its key stays in WORK and is deleted
  _dapr_pki_ca_config "Nemesis Dapr root" "" > "$work/root.cnf"
  openssl req -x509 -newkey "ec:$work/ec.param" -nodes -sha256 -days 365 -config "$work/root.cnf" -extensions v3 \
    -keyout "$work/root.key" -out "$dir/ca.crt" > /dev/null 2>&1 || return 1
  # Issuer: signed by the root, named after Sentry's SPIFFE ID (as Sentry's own issuer certificate is)
  _dapr_pki_ca_config "$DAPR_PKI_SENTRY_ID" ", pathlen:0" > "$work/issuer.cnf"
  openssl req -new -newkey "ec:$work/ec.param" -nodes -config "$work/issuer.cnf" \
    -keyout "$dir/issuer.key" -out "$work/issuer.csr" > /dev/null 2>&1 || return 1
  openssl x509 -req -in "$work/issuer.csr" -sha256 -days 365 -CA "$dir/ca.crt" -CAkey "$work/root.key" \
    -set_serial "0x$(openssl rand -hex 16)" -extfile "$work/issuer.cnf" -extensions v3 \
    -out "$dir/issuer.crt" > /dev/null 2>&1 || return 1
  # Token signing key: RS256, used here and deleted with WORK
  openssl genrsa -out "$work/signing.key" 2048 > /dev/null 2>&1 || return 1
  n="$(openssl rsa -in "$work/signing.key" -noout -modulus 2>/dev/null | cut -d= -f2 | _dapr_pki_hex_b64url)"
  e="AQAB" # 65537, genrsa's exponent
  [ -n "$n" ] || return 1
  printf '{"keys":[{"kty":"RSA","alg":"RS256","use":"sig","kid":"%s","n":"%s","e":"%s"}]}\n' "$kid" "$n" "$e" \
    > "$dir/jwks.json"
  header="$(printf '{"alg":"RS256","kid":"%s","typ":"JWT"}' "$kid" | _dapr_pki_b64url)"
  while read -r name id; do
    claims="$(printf '{"aud":"%s","sub":"%s"}' "$DAPR_PKI_SENTRY_ID" "$id" | _dapr_pki_b64url)"
    printf '%s.%s.%s\n' "$header" "$claims" \
      "$(printf '%s.%s' "$header" "$claims" | openssl dgst -sha256 -sign "$work/signing.key" -binary | _dapr_pki_b64url)" \
      > "$dir/$name" || return 1
  done < <(_dapr_pki_tokens)
}

# Make sure DIR holds a current PKI (see the top of this file)
ensure_dapr_pki() {
  local dir=$1 new old work
  if _dapr_pki_current "$dir"; then
    chmod 700 "$dir"
    return 0
  fi
  new="$dir.new"
  old="$dir.old"
  rm -rf "$new" "$old"
  mkdir -p "$new" && chmod 700 "$new" || return 1
  work="$(mktemp -d)" || return 1
  if ! _dapr_pki_build "$new" "$work"; then
    rm -rf "$new" "$work"
    echo "Error: could not create the Dapr sidecar certificates in $dir (is openssl installed?)" >&2
    return 1
  fi
  rm -rf "$work"
  # Readable by the sidecars' non-root user through their bind mounts; the directory keeps other host users out
  chmod 644 "$new"/*
  [ -f "$dir/README.md" ] && cp -p "$dir/README.md" "$new/"
  if [ -e "$dir" ]; then mv "$dir" "$old" || return 1; fi
  mv "$new" "$dir" || return 1
  rm -rf "$old"
  chmod 700 "$dir"
  echo "Created the Dapr sidecars' certificate authority and tokens in ${dir}."
}

# Export DAPR_TRUST_ANCHORS, the root certificate (daprd reads it only from its environment)
export_dapr_trust_anchors() {
  local anchors
  anchors="$(cat "$1/ca.crt" 2>/dev/null)"
  export "DAPR_TRUST_ANCHORS=${anchors}"
}
