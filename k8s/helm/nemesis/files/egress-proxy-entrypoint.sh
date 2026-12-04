#!/bin/bash
# Nemesis egress proxy: renders the vey-proxy configuration from the environment, then runs vey-proxy.
#
# The only way out to the internet for Nemesis containers (Docker Compose: the only service on a non-internal
# network besides Traefik; Kubernetes: the only pod whose NetworkPolicy allows internet egress). It is an
# authenticated HTTP forward proxy (CONNECT for HTTPS, plain HTTP forwarding) that never decrypts TLS:
#   - each client role has its own user and password, and may only reach the destinations allowed for it
#   - destinations that resolve to private, loopback, link-local, CGNAT, multicast or ULA addresses (the
#     Nemesis services themselves, cloud metadata at 169.254.169.254, the LAN) are always refused
#   - every request is logged to stdout ("key: value" fields: user, destination, address, bytes, result);
#     passwords and request headers are never logged
#
# Environment (passwords come from .env / the Helm Secret; a role whose password is empty has no user):
#   EGRESS_PROXY_<ROLE>_PASSWORD   password of the role's user (ROLE: LLM, ALERTING, TITUS, JUPYTER, SYMBOLS, SSO,
#                                  CONNECTORS)
#   EGRESS_PROXY_<ROLE>_ALLOW      destinations the role may reach: comma/space-separated host names;
#                                  "*.example.com" allows example.com and every subdomain of it,
#                                  "~^regex$" allows the host names the anchored regex matches (no commas,
#                                  quotes or whitespace), "*" allows every public destination. Empty: nothing.
#   EGRESS_PROXY_ALLOWED_PORTS     destination ports every role may reach (default: 443,80)
#   ENABLE_VALIDATION              the titus user exists only when this is true (Titus secret validation; true/1/yes,
#                                  as the scanner reads it)
#   EGRESS_PROXY_PORT              listening port (default 3128)
#   EGRESS_PROXY_STORAGE_PASSWORD  the storage role (an external S3 store, STORAGE_BACKEND=s3): it has its own listener,
#   EGRESS_PROXY_STORAGE_ALLOW       EGRESS_PROXY_STORAGE_PORT (default 3129), which may reach private (LAN) addresses
#   EGRESS_PROXY_STORAGE_PORTS       for an on-premises store, but only the exact host names or IPv4 addresses in
#                                    EGRESS_PROXY_STORAGE_ALLOW (no wildcards), on EGRESS_PROXY_STORAGE_PORTS (default
#                                    443); never loopback, link-local (cloud metadata) or multicast. No storage user
#                                    without both a password and an allowlist.
#   EGRESS_PROXY_CONF_DIR          where the rendered config is written (default /run/vey-proxy/conf, a tmpfs)
#   EGRESS_PROXY_RENDER_ONLY       "true": print the rendered config (password hashes included) and exit
set -euo pipefail
# Portable to bash 3.2 (macOS, where the tests also run it) as well as the image's bash 5: no inherit_errexit there, so
# every command substitution that can fail is checked explicitly (|| exit 1)
shopt -s inherit_errexit 2> /dev/null || true

CONF_DIR="${EGRESS_PROXY_CONF_DIR:-/run/vey-proxy/conf}"
PORT="${EGRESS_PROXY_PORT:-3128}"
PORTS="${EGRESS_PROXY_ALLOWED_PORTS:-443,80}"
STORAGE_PORT="${EGRESS_PROXY_STORAGE_PORT:-3129}"
STORAGE_PORTS="${EGRESS_PROXY_STORAGE_PORTS:-443}"

die() {
  echo "egress-proxy: $*" >&2
  exit 1
}

# Lower case (bash 3.2 has no ${var,,})
lower() {
  printf '%s' "$1" | tr '[:upper:]' '[:lower:]'
}

# Host name, "*.domain" or "*" (validated so a value can't inject YAML)
HOST_RE='^(\*|(\*\.)?[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*)$'
# "~^regex$": an anchored regex over host names, of regex characters only (no quote, comma or space: it is written
# single-quoted into the config, and the list is comma/space-separated); vey-proxy refuses one that doesn't compile
REGEX_RE='^~\^[]A-Za-z0-9_.\\()|?*+{}[-]+\$$'

# Never reached, whatever a role's allowlist says (checked on the resolved address of every connection)
BLOCKED_NETWORKS=(
  0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24
  192.88.99.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4
  ::/128 ::1/128 ::ffff:0:0/96 64:ff9b::/96 64:ff9b:1::/48 100::/64 2001:db8::/32 2002::/16 fc00::/7 fe80::/10
  ff00::/8
)

# Never reached by the storage role either (its listener may reach private LAN addresses, for an on-premises store)
STORAGE_BLOCKED_NETWORKS=(
  0.0.0.0/8 127.0.0.0/8 169.254.0.0/16 192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 198.18.0.0/15 198.51.100.0/24
  203.0.113.0/24 224.0.0.0/4 240.0.0.0/4
  ::/128 ::1/128 ::ffff:0:0/96 64:ff9b::/96 64:ff9b:1::/48 100::/64 2001:db8::/32 2002::/16 fe80::/10 ff00::/8
)
IPV4_RE='^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$'

# The ports in a comma/space-separated list (from the variable named NAME) as a YAML list
ports_yaml() {
  local list=$1 name=$2 port ports=() out=""
  IFS=$', \t\n' read -r -a ports <<< "$list" || true
  # (${a[@]+"${a[@]}"}: an empty array is "unbound" under set -u before bash 4.4)
  for port in ${ports[@]+"${ports[@]}"}; do
    [[ "$port" =~ ^[0-9]{1,5}$ ]] && ((port >= 1 && port <= 65535)) || die "invalid port in ${name}: $port"
    out+="${out:+, }${port}"
  done
  [ -n "$out" ] || die "${name} is empty"
  printf '[%s]' "$out"
}

# Print a static_users entry for one role. PORTS_LIST: its destination ports (from the variable PORTS_NAME). With
# STRICT=true (the storage role, whose listener may reach private addresses) only exact host names and IPv4
# addresses are accepted: no "*", "*.domain" or regex.
user_yaml() {
  local role=$1 password=$2 allow=$3 ports_list=$4 ports_name=$5 strict=${6:-false}
  local entry entries=() exact=() suffix=() regex=() subnet=() any=false hash salt
  # Split on commas and whitespace (read, not word splitting: "*" must not glob)
  IFS=$', \t\n' read -r -a entries <<< "$allow" || true
  for entry in ${entries[@]+"${entries[@]}"}; do
    if [ "$strict" = true ]; then
      if [[ "$entry" =~ $IPV4_RE ]]; then
        local octet
        for octet in "${BASH_REMATCH[@]:1}"; do
          ((10#$octet <= 255)) || die "invalid IPv4 address '${entry}' for the ${role} role"
        done
        subnet+=("${entry}/32")
        continue
      fi
      [[ "$entry" =~ $HOST_RE && "$entry" != *"*"* ]] \
        || die "invalid destination '${entry}' for the ${role} role (exact host names or IPv4 addresses only)"
      exact+=("$(lower "$entry")")
      continue
    fi
    if [[ "$entry" == "~"* ]]; then
      [[ "$entry" =~ $REGEX_RE ]] || die "invalid destination '${entry}' for the ${role} role (a regex is ~^...\$)"
      regex+=("${entry#\~}")
      continue
    fi
    [[ "$entry" =~ $HOST_RE ]] || die "invalid destination '${entry}' for the ${role} role (use host names, *.domain, ~^regex\$ or *)"
    entry="$(lower "$entry")"
    case "$entry" in
      "*") any=true ;;
      "*."*) suffix+=("${entry#\*.}") ;;
      *) exact+=("$entry") ;;
    esac
  done
  # Outside the heredoc below, so a bad port list stops the proxy (a failure inside a heredoc goes unnoticed)
  local ports
  ports="$(ports_yaml "$ports_list" "$ports_name")" || exit 1
  salt="$(openssl rand -hex 8)" || exit 1
  hash="$(printf '%s\n' "$password" | openssl passwd -6 -salt "$salt" -stdin)" || exit 1
  [[ "$hash" == '$6$'* ]] || die "could not hash the ${role} password"
  cat << EOF
      - name: ${role}
        token: '${hash}'
        proxy_request_filter: [HttpForward, HttpsForward, HttpConnect]
        dst_port_filter: ${ports}
EOF
  if [ "$any" = true ]; then
    return 0
  fi
  echo "        dst_host_filter_set:"
  echo "          exact_match:"
  echo "            default: forbid"
  if [ ${#exact[@]} -gt 0 ]; then
    echo "            permit: [$(IFS=,; echo "${exact[*]}" | sed 's/,/, /g')]"
  fi
  echo "          suffix_match:"
  echo "            default: forbid"
  if [ ${#suffix[@]} -gt 0 ]; then
    echo "            permit: [$(IFS=,; echo "${suffix[*]}" | sed 's/,/, /g')]"
  fi
  if [ ${#subnet[@]} -gt 0 ]; then
    echo "          subnet_match:"
    echo "            default: forbid"
    echo "            permit: [$(IFS=,; echo "${subnet[*]}" | sed 's/,/, /g')]"
  fi
  if [ ${#regex[@]} -gt 0 ]; then
    echo "          regex_match:"
    echo "            default: forbid"
    local quoted=() r
    for r in "${regex[@]}"; do quoted+=("'${r}'"); done
    echo "            permit: [$(IFS=,; echo "${quoted[*]}" | sed "s/','/', '/g")]"
  fi
}

render() {
  local users="" role password allow
  # role:password-variable:allow-variable:default allowlist
  for spec in "llm:EGRESS_PROXY_LLM_PASSWORD:EGRESS_PROXY_LLM_ALLOW:" \
    "alerting:EGRESS_PROXY_ALERTING_PASSWORD:EGRESS_PROXY_ALERTING_ALLOW:" \
    "titus:EGRESS_PROXY_TITUS_PASSWORD:EGRESS_PROXY_TITUS_ALLOW:" \
    "jupyter:EGRESS_PROXY_JUPYTER_PASSWORD:EGRESS_PROXY_JUPYTER_ALLOW:pypi.org,files.pythonhosted.org" \
    "symbols:EGRESS_PROXY_SYMBOLS_PASSWORD:EGRESS_PROXY_SYMBOLS_ALLOW:msdl.microsoft.com,~^vsblobprodscussu(1shard([1-9]|1[0-9]|2[0-4])|5shard([1-9]|[1-8][0-9]|90))\.blob\.core\.windows\.net$" \
    "sso:EGRESS_PROXY_SSO_PASSWORD:EGRESS_PROXY_SSO_ALLOW:" \
    "connectors:EGRESS_PROXY_CONNECTORS_PASSWORD:EGRESS_PROXY_CONNECTORS_ALLOW:"; do
    IFS=: read -r role pw_var allow_var default_allow <<< "$spec"
    password="${!pw_var:-}"
    if [ -z "$password" ]; then
      echo "egress-proxy: no ${pw_var}; the ${role} role has no user" >&2
      continue
    fi
    if [ "$role" = titus ] && [[ ! "${ENABLE_VALIDATION:-false}" =~ ^(true|True|TRUE|1|yes|Yes|YES)$ ]]; then
      echo "egress-proxy: Titus secret validation is off (ENABLE_VALIDATION); the titus role has no user" >&2
      continue
    fi
    allow="${!allow_var-$default_allow}"
    users+="$(user_yaml "$role" "$password" "$allow" "$PORTS" EGRESS_PROXY_ALLOWED_PORTS)"$'\n' || exit 1
    echo "egress-proxy: role ${role} may reach: ${allow:-(nothing)}" >&2
  done
  [ -n "$users" ] || users=$'      []\n'

  # The storage role: its own user group, listener and escaper (see the header)
  local storage_users="" storage_blocked="" storage_group="" storage_server="" storage_escaper="" net
  if [ -n "${EGRESS_PROXY_STORAGE_PASSWORD:-}" ] && [ -n "${EGRESS_PROXY_STORAGE_ALLOW:-}" ]; then
    [ "$STORAGE_PORT" != "$PORT" ] || die "EGRESS_PROXY_STORAGE_PORT must differ from EGRESS_PROXY_PORT"
    storage_users="$(user_yaml storage "$EGRESS_PROXY_STORAGE_PASSWORD" "$EGRESS_PROXY_STORAGE_ALLOW" \
      "$STORAGE_PORTS" EGRESS_PROXY_STORAGE_PORTS true)"$'\n' || exit 1
    echo "egress-proxy: role storage may reach (on port ${STORAGE_PORT}): ${EGRESS_PROXY_STORAGE_ALLOW}" >&2
    for net in "${STORAGE_BLOCKED_NETWORKS[@]}"; do
      storage_blocked+="          - ${net}"$'\n'
    done
    storage_group="  - name: storage
    static_users:
${storage_users}"
    storage_server="  - name: storage
    type: http_proxy
    escaper: storage_direct
    user_group: storage
    listen: \"0.0.0.0:${STORAGE_PORT}\"
"
    storage_escaper="  - name: storage_direct
    type: direct_fixed
    resolver: default
    no_ipv6: true
    resolve_strategy: IPv4Only
    # Private (LAN) addresses are allowed for this role only: an on-premises store
    egress_network_filter:
      default: permit
      forbid:
${storage_blocked}"
  else
    echo "egress-proxy: no EGRESS_PROXY_STORAGE_PASSWORD/ALLOW; the storage role has no user (bundled storage)" >&2
  fi

  local blocked=""
  for net in "${BLOCKED_NETWORKS[@]}"; do
    blocked+="          - ${net}"$'\n'
  done

  cat << EOF
# Rendered by entrypoint.sh at container start; do not edit
runtime:
  thread_number: 2

log:
  default: discard
  task: stdout
  escape: stdout
  resolve: stdout

user_group:
  - name: roles
    static_users:
${users}${storage_group}
server:
  - name: http
    type: http_proxy
    escaper: direct
    user_group: roles
    listen: "0.0.0.0:${PORT}"
${storage_server}
resolver:
  - name: default
    type: c-ares

escaper:
  - name: direct
    type: direct_fixed
    resolver: default
    no_ipv6: true
    resolve_strategy: IPv4Only
    # Checked on the resolved address of every connection, whatever the requested host name
    egress_network_filter:
      default: permit
      forbid:
${blocked}${storage_escaper}
EOF
}

config="$(render)" || exit 1
if [ "${EGRESS_PROXY_RENDER_ONLY:-false}" = true ]; then
  printf '%s\n' "$config"
  exit 0
fi
mkdir -p "$CONF_DIR"
umask 077
printf '%s\n' "$config" > "${CONF_DIR}/main.yaml"
exec vey-proxy -c "${CONF_DIR}/main.yaml" -G egress -C /run/vey-proxy "$@"
