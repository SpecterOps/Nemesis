#!/bin/bash
# TLS certificate for Traefik (infra/traefik/certs/server.crt + server.key). Sourced by tools/nemesis-ctl.sh after
# lib/env_secrets.sh; the CLI port is projects/cli/nemesis_cli/ctl/tlscert.py and must behave the same.

# Marks certificates this script made, so it renews only its own (a user's certificate only gets a warning)
SELF_SIGNED_ORG="Nemesis self-signed"
RENEW_WITHIN_SECONDS=$((30 * 24 * 3600))

# Hostname or IP from NEMESIS_URL (environment first, then ENV_FILE), or nothing
nemesis_url_host() {
  local env_file=$1 url
  url="${NEMESIS_URL:-}"
  [ -n "$url" ] || url="$(env_file_value "$env_file" NEMESIS_URL)"
  url="${url#*://}"
  url="${url%%/*}"
  url="${url##*@}"
  case "$url" in
    \[*) url="${url#[}"; url="${url%%]*}" ;; # [IPv6]:port
    *) url="${url%%:*}" ;;
  esac
  printf '%s' "$url"
}

# Export NEMESIS_TLS_CERT_SHA256, the certificate's fingerprint: Traefik reads the certificate only when it loads its
# configuration, so compose.yaml passes it this value to recreate Traefik whenever the certificate changes
export_tls_certificate_fingerprint() {
  local fingerprint
  fingerprint="$(openssl x509 -in "$1/server.crt" -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2)"
  export "NEMESIS_TLS_CERT_SHA256=${fingerprint}"
}

# The openssl config of the self-signed certificate (the same with OpenSSL and LibreSSL): its subject and extensions.
# CA:TRUE lets a client trust the certificate itself as its CA (e.g. monitor_folder.sh --ca-file).
tls_certificate_config() {
  printf '%s\n' "[req]" "prompt = no" "distinguished_name = dn" \
    "[dn]" "O = ${SELF_SIGNED_ORG}" "CN = $1" \
    "[v3]" "subjectKeyIdentifier = hash" "authorityKeyIdentifier = keyid:always" \
    "basicConstraints = critical, CA:TRUE" "subjectAltName = $2"
}

# Make sure CERT_DIR holds a usable certificate: create a self-signed one when there is none, renew a self-signed
# one that expires within 30 days. A certificate you supplied is never replaced, only warned about when it is about
# to expire.
ensure_tls_certificate() {
  local cert_dir=$1 env_file=$2 crt key host san
  crt="$cert_dir/server.crt"
  key="$cert_dir/server.key"
  if [ -f "$crt" ] && [ -f "$key" ]; then
    if openssl x509 -in "$crt" -noout -checkend "$RENEW_WITHIN_SECONDS" > /dev/null 2>&1; then
      return 0
    elif openssl x509 -in "$crt" -noout -subject 2>/dev/null | grep -q "$SELF_SIGNED_ORG"; then
      echo "Renewing the self-signed TLS certificate (it expires within 30 days)."
    else
      echo "Warning: the TLS certificate $crt expires within 30 days (or has expired); replace it." >&2
      return 0
    fi
  fi

  host="$(nemesis_url_host "$env_file")"
  # It goes into the certificate's config: host name / IP characters only
  if [ -n "$host" ] && ! [[ "$host" =~ ^[A-Za-z0-9.:-]+$ ]]; then
    echo "Error: NEMESIS_URL's host '$host' is not a host name or IP address; can't create a TLS certificate" >&2
    return 1
  fi
  san="DNS:localhost,IP:127.0.0.1"
  if [ -n "$host" ] && [ "$host" != localhost ] && [ "$host" != 127.0.0.1 ]; then
    if [[ "$host" =~ ^[0-9.]+$ || "$host" == *:* ]]; then
      san="$san,IP:$host"
    else
      san="$san,DNS:$host"
    fi
  fi
  mkdir -p "$cert_dir"
  # Works with OpenSSL and LibreSSL (macOS's openssl) alike: the curve comes from a parameter file instead of
  # -pkeyopt, the subject and extensions from a config file instead of -subj/-addext
  tls_certificate_config "${host:-localhost}" "$san" > "$cert_dir/.openssl.cnf.new"
  if ! openssl ecparam -name prime256v1 -out "$cert_dir/.ecparam.new" > /dev/null 2>&1 \
    || ! openssl req -x509 -newkey "ec:$cert_dir/.ecparam.new" -nodes -sha256 -days 365 \
      -config "$cert_dir/.openssl.cnf.new" -extensions v3 \
      -keyout "$key.new" -out "$crt.new" > /dev/null 2>&1; then
    rm -f "$key.new" "$crt.new" "$cert_dir/.ecparam.new" "$cert_dir/.openssl.cnf.new"
    echo "Error: could not create a TLS certificate in $cert_dir (is openssl installed?)" >&2
    return 1
  fi
  rm -f "$cert_dir/.ecparam.new" "$cert_dir/.openssl.cnf.new"
  chmod 600 "$key.new"
  mv -f "$key.new" "$key"
  mv -f "$crt.new" "$crt"
  echo "Created a self-signed TLS certificate for ${host:-localhost} in ${cert_dir}" \
    "(put your own server.crt/server.key there to use a different one)."
}
