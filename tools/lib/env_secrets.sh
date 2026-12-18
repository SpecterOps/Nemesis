#!/bin/bash
# Helpers for .env: random secrets for its <N_CHAR_RANDOM_STRING> placeholders, the required-settings check and
# the values compose needs. Sourced by tools/nemesis-ctl.sh.
# Values are never printed; only the affected line of the env file is touched.

# Print the (unquoted) value of NAME from ENV_FILE, or nothing when unset.
# Follows the docker compose .env rules for comments: in an unquoted value, " #" (whitespace then #)
# starts an inline comment, while a "#" with no whitespace before it is part of the value; a quoted
# value keeps every "#" inside the quotes, and a comment may follow the closing quote.
env_file_value() {
  local env_file=$1 name=$2 raw value
  # (|| true: no matching line is fine under set -euo pipefail)
  raw="$({ grep -E "^[[:space:]]*${name}=" "$env_file" || true; } | tail -n 1 | cut -d= -f2-)"
  # Strip leading/trailing whitespace
  value="${raw#"${raw%%[![:space:]]*}"}"
  value="${value%"${value##*[![:space:]]}"}"
  if [[ "$value" =~ ^\"([^\"]*)\"[[:space:]]*(#.*)?$ ]] || [[ "$value" =~ ^\'([^\']*)\'[[:space:]]*(#.*)?$ ]]; then
    value="${BASH_REMATCH[1]}"
  elif [[ "$value" =~ ^\"(.*)\"$ ]] || [[ "$value" =~ ^\'(.*)\'$ ]]; then
    # Quotes inside a quoted value: keep everything between the outer quotes
    value="${BASH_REMATCH[1]}"
  elif [[ "$raw" =~ ^[[:space:]]+# ]]; then
    # NAME= # comment -> empty
    value=""
  else
    # Unquoted: drop an inline " # comment" and the whitespace before it
    value="${value%%[[:space:]]#*}"
    value="${value%"${value##*[![:space:]]}"}"
  fi
  printf '%s\n' "$value"
}

# Restrict ENV_FILE (which holds every deployment secret) to its owner. A failure (e.g. a file owned by
# another user) is reported but not fatal.
restrict_env_file_permissions() {
  local env_file=$1
  if ! chmod 600 "$env_file" 2> /dev/null; then
    echo "Warning: could not restrict permissions on ${env_file}; run: chmod 600 ${env_file}" >&2
  fi
  return 0
}

# Warn (without changing anything) when ENV_FILE is readable or writable by group/others. Files this
# script writes to are restricted automatically; an untouched .env is left to the operator, since some
# deployments share it deliberately.
warn_if_env_file_shared() {
  local env_file=$1 mode
  [ -f "$env_file" ] || return 0
  mode="$(stat -c %a "$env_file" 2> /dev/null || stat -f %Lp "$env_file" 2> /dev/null)" || return 0
  [[ "$mode" =~ ^[0-7]+$ ]] || return 0
  if (((8#$mode & 8#077) != 0)); then
    echo "Warning: ${env_file} (mode ${mode}) is accessible to other users and holds secrets; consider: chmod 600 ${env_file}" >&2
  fi
  return 0
}

# Set NAME="VALUE" in ENV_FILE, rewriting an existing line or appending a new one, then restrict the
# file to mode 0600.
set_env_file_value() {
  local env_file=$1 name=$2 value=$3 tmp
  if grep -qE "^[[:space:]]*${name}=" "$env_file"; then
    # The temporary copy holds every secret: mktemp creates it with mode 0600, next to the env file.
    tmp="$(umask 077 && mktemp "${env_file}.XXXXXX")" || return 1
    # Rewrite in place (cat > keeps the file's owner)
    if awk -v n="$name" -v v="$value" '$0 ~ "^[[:space:]]*" n "=" { print n "=\"" v "\""; next } { print }' \
      "$env_file" > "$tmp" && cat "$tmp" > "$env_file"; then
      rm -f "$tmp"
    else
      rm -f "$tmp"
      return 1
    fi
  else
    printf '\n%s="%s"\n' "$name" "$value" >> "$env_file"
  fi
  restrict_env_file_permissions "$env_file"
}

# A value of <N_CHAR_RANDOM_STRING> in .env (env.example's secrets) stands for N random letters and digits.
RANDOM_PLACEHOLDER_RE='<([0-9]+)_CHAR_RANDOM_STRING>'

# Print N random letters and digits (nothing docker compose, a URL or a shell treats specially).
random_alnum() {
  local n=$1 out=""
  while [ ${#out} -lt "$n" ]; do
    # head reads a fixed amount, so no stage of the pipe is cut off early (set -o pipefail)
    out+="$(head -c $((n * 8)) /dev/urandom | LC_ALL=C tr -dc 'A-Za-z0-9')"
  done
  printf '%s' "${out:0:n}"
}

# Replace every <N_CHAR_RANDOM_STRING> in ENV_FILE (outside comments) with N random letters and digits, save the
# file (mode 0600), and name each setting that got a value. Values are never printed.
# Usage: fill_random_placeholders ENV_FILE
fill_random_placeholders() {
  local env_file=$1 tmp line name n filled=()
  [ -f "$env_file" ] || return 0
  grep -qE "$RANDOM_PLACEHOLDER_RE" "$env_file" || return 0
  # The temporary copy holds every secret: mktemp creates it with mode 0600, next to the env file.
  tmp="$(umask 077 && mktemp "${env_file}.XXXXXX")" || return 1
  while IFS= read -r line || [ -n "$line" ]; do
    if [[ ! "$line" =~ ^[[:space:]]*# ]] && [[ "$line" =~ $RANDOM_PLACEHOLDER_RE ]]; then
      name="${line%%=*}"
      name="${name#"${name%%[![:space:]]*}"}"
      while [[ "$line" =~ $RANDOM_PLACEHOLDER_RE ]]; do
        n="${BASH_REMATCH[1]}"
        if [ "$n" -lt 8 ] || [ "$n" -gt 256 ]; then
          echo "Error: ${name}: <${n}_CHAR_RANDOM_STRING> must ask for 8 to 256 characters" >&2
          rm -f "$tmp"
          return 1
        fi
        line="${line/"${BASH_REMATCH[0]}"/$(random_alnum "$n")}"
      done
      filled+=("$name")
    fi
    printf '%s\n' "$line"
  done < "$env_file" > "$tmp"
  # Rewrite in place (cat > keeps the file's owner)
  if ! cat "$tmp" > "$env_file"; then
    rm -f "$tmp"
    return 1
  fi
  rm -f "$tmp"
  restrict_env_file_permissions "$env_file"
  for name in "${filled[@]}"; do
    echo "Generated a random ${name} in ${env_file}."
  done
}

# Append to ENV_FILE each generated secret of ENV_EXAMPLE (a <N_CHAR_RANDOM_STRING> value) it has no line for at all,
# with a fresh random value (an older .env lacks a secret a newer release added). Present keys (even empty) and
# existing lines are untouched. Saves the file (mode 0600) and names each secret added. Values are never printed.
# Usage: add_missing_generated_secrets ENV_FILE ENV_EXAMPLE
add_missing_generated_secrets() {
  local env_file=$1 env_example=$2 line name n new added=()
  [ -f "$env_file" ] && [ -f "$env_example" ] || return 0
  while IFS= read -r line || [ -n "$line" ]; do
    [[ ! "$line" =~ ^[[:space:]]*# ]] && [[ "$line" =~ $RANDOM_PLACEHOLDER_RE ]] && [[ "$line" == *=* ]] || continue
    line="${line#"${line%%[![:space:]]*}"}"
    name="${line%%=*}"
    name="${name%"${name##*[![:space:]]}"}"
    grep -qE "^[[:space:]]*${name}=" "$env_file" && continue
    while [[ "$line" =~ $RANDOM_PLACEHOLDER_RE ]]; do
      n="${BASH_REMATCH[1]}"
      if [ "$n" -lt 8 ] || [ "$n" -gt 256 ]; then
        echo "Error: ${name}: <${n}_CHAR_RANDOM_STRING> must ask for 8 to 256 characters" >&2
        return 1
      fi
      line="${line/"${BASH_REMATCH[0]}"/$(random_alnum "$n")}"
    done
    # Start on a new line when the file doesn't end with one
    if [ -s "$env_file" ] && [ -n "$(tail -c 1 "$env_file")" ]; then
      printf '\n' >> "$env_file"
    fi
    printf '%s\n' "$line" >> "$env_file"
    added+=("$name")
  done < "$env_example"
  [ ${#added[@]} -gt 0 ] || return 0
  restrict_env_file_permissions "$env_file"
  for name in "${added[@]}"; do
    echo "Added a generated ${name} to .env (it was missing)."
  done
}

# The settings COMPOSE_FILE requires, one per line: "NAME:" for ${NAME:?...} (must not be empty) and "NAME" for
# ${NAME?...} (must be present, may be empty). Commented-out lines don't count.
# Usage: required_compose_settings COMPOSE_FILE
required_compose_settings() {
  local compose_file=$1
  [ -f "$compose_file" ] || return 0
  { grep -vE '^[[:space:]]*#' "$compose_file" || true; } | { grep -oE '\$\{[A-Za-z0-9_]+:?\?' || true; } |
    sed -E 's/^\$\{([A-Za-z0-9_]+)(:?)\?$/\1\2/' | sort -u
}

# The settings compose requires that the start scripts derive after check_required_settings (each service's S3 keys
# and the S3 proxy from the object store settings, the Dapr trust anchors from infra/dapr/pki): never in .env.
# Like nemesis_cli/ctl/envfile.py is_derived_setting.
# Usage: is_derived_setting NAME
is_derived_setting() {
  case "$1" in
    S3_ACCESS_KEY_* | S3_SECRET_KEY_* | S3_PROXY_URL | DAPR_TRUST_ANCHORS) return 0 ;;
    *) return 1 ;;
  esac
}

# Fail, naming each one, when a setting compose requires has no value in the environment or
# ENV_FILE: Nemesis has no hidden defaults, env.example lists every one with its value.
# Usage: check_required_settings ENV_FILE COMPOSE_FILE
check_required_settings() {
  local env_file=$1 compose_file=$2 entry name missing=" " list=""
  # shellcheck disable=SC2046  # one name per word
  for entry in $(required_compose_settings "$compose_file"); do
    name="${entry%:}"
    [[ "$missing" == *" $name "* ]] && continue
    is_derived_setting "$name" && continue
    if [[ "$entry" == *: ]]; then
      [ -n "${!name:-}" ] && continue
      [ -f "$env_file" ] && [ -n "$(env_file_value "$env_file" "$name")" ] && continue
    else
      [ -n "${!name+x}" ] && continue
      [ -f "$env_file" ] && grep -qE "^[[:space:]]*${name}=" "$env_file" && continue
    fi
    missing+="$name "
    list+="  ${name}"$'\n'
  done
  if [ -n "$list" ]; then
    printf 'Error: these settings have no default and must be set (env.example explains each one):\n%s' "$list" >&2
    return 1
  fi
}

# Percent-encode a value for the user or password part of a URL (bytes, so UTF-8 works too).
url_encode() {
  local LC_ALL=C value=$1 out="" char code hex i
  for ((i = 0; i < ${#value}; i++)); do
    char="${value:i:1}"
    case "$char" in
      [A-Za-z0-9._~-]) out+="$char" ;;
      *)
        # The byte's value: bash reports a byte >= 0x80 sign-extended (3.2, macOS) or as a larger code point (some
        # bash 5 builds), so keep its low 8 bits
        printf -v code '%d' "'$char"
        code=$((code & 255))
        printf -v hex '%%%02X' "$code"
        out+="$hex"
        ;;
    esac
  done
  printf '%s' "$out"
}

# compose.yaml builds connection URLs (postgresql://user:pass@host, amqp://...) from
# ${NAME_URLENC:-${NAME}}. Export NAME_URLENC for each credential so passwords with @ : / # % or
# spaces work (issue #81); a plain `docker compose` without them still works for URL-safe values.
# Values are never printed. A "$" is refused: compose expands it inside .env values, so the
# encoded copy would no longer match what compose passes to Postgres/RabbitMQ.
# Usage: export_url_encoded_credentials ENV_FILE NAME...
export_url_encoded_credentials() {
  local env_file=$1 name value bad=()
  shift
  for name in "$@"; do
    value="${!name:-}"
    [ -n "$value" ] || value="$(env_file_value "$env_file" "$name")"
    [ -n "$value" ] || continue
    if [[ "$value" == *'$'* ]]; then
      bad+=("$name")
      continue
    fi
    export "${name}_URLENC=$(url_encode "$value")"
  done
  if [ ${#bad[@]} -gt 0 ]; then
    echo "Error: ${bad[*]} contain(s) '\$', which docker compose expands inside .env values. Use a value without '\$'." >&2
    return 1
  fi
}

# For `stop`/`clean`: docker compose interpolates the whole file even for `down`, and refuses to run when a
# required (${NAME:?}) value is missing. Export a throwaway value for each NAME that has no value in the
# environment or ENV_FILE, so a deployment that never started (or has no .env) can still be torn down.
# Nothing is written to ENV_FILE and nothing is generated there.
# Usage: export_placeholders_for_compose_down ENV_FILE NAME...
# The services with their own identity in the bundled SeaweedFS (infra/seaweedfs/entrypoint.sh, which gives each only
# the actions it needs); compose.yaml gives each its S3_ACCESS_KEY_<NAME> and S3_SECRET_KEY_<NAME>
S3_SERVICES=(web-api file-enrichment document-conversion agents decompiler dotnet titus housekeeping archive-worker)

# Export each service's S3 keys, S3_ACCESS_KEY_<NAME> and S3_SECRET_KEY_<NAME>, like nemesis_cli/ctl/envfile.py
# s3_service_keys. The bundled SeaweedFS: the service's own identity, access key "<S3_ACCESS_KEY>-<service>" and secret
# key the SHA-256 (hex) of "<service>:<S3_SECRET_KEY>" (the entrypoint derives the same), so no service holds the admin
# key or another service's. An external store: its own keys, the same for every service.
# Usage: export_s3_service_keys ENV_FILE BACKEND
export_s3_service_keys() {
  local env_file=$1 backend=$2 access secret service suffix
  access="${S3_ACCESS_KEY:-}"
  [ -n "$access" ] || access="$(env_file_value "$env_file" S3_ACCESS_KEY)"
  secret="${S3_SECRET_KEY:-}"
  [ -n "$secret" ] || secret="$(env_file_value "$env_file" S3_SECRET_KEY)"
  for service in "${S3_SERVICES[@]}"; do
    suffix="$(printf '%s' "$service" | tr 'a-z-' 'A-Z_')"
    if [ "$backend" = seaweedfs ]; then
      export "S3_ACCESS_KEY_${suffix}=${access}-${service}"
      export "S3_SECRET_KEY_${suffix}=$(printf '%s:%s' "$service" "$secret" | openssl dgst -sha256 -r | cut -d' ' -f1)"
    else
      export "S3_ACCESS_KEY_${suffix}=${access}" "S3_SECRET_KEY_${suffix}=${secret}"
    fi
  done
}

# The object store (STORAGE_BACKEND), like nemesis_cli/ctl/envfile.py storage_environment. Sets STORAGE_SEAWEEDFS
# (true: run the bundled SeaweedFS, its compose profile) and exports what compose needs:
# - each service's S3 keys (export_s3_service_keys);
# - the bundled SeaweedFS: no proxy, and no storage user on the egress proxy;
# - an external store: S3_PROXY_URL (the egress proxy's storage listener, as the storage user), and the storage
#   role's allowlist and ports from S3_ENDPOINT's host and port unless EGRESS_PROXY_STORAGE_ALLOW / _PORTS are set.
# Usage: export_storage_environment ENV_FILE
STORAGE_PROXY_PORT=3129
export_storage_environment() {
  local env_file=$1 backend endpoint scheme host port password
  backend="${STORAGE_BACKEND:-}"
  [ -n "$backend" ] || backend="$(env_file_value "$env_file" STORAGE_BACKEND)"
  endpoint="${S3_ENDPOINT:-}"
  [ -n "$endpoint" ] || endpoint="$(env_file_value "$env_file" S3_ENDPOINT)"
  endpoint="${endpoint#"${endpoint%%[![:space:]]*}"}"
  endpoint="${endpoint%"${endpoint##*[![:space:]]}"}"
  if [ "$backend" != seaweedfs ] && [ "$backend" != s3 ]; then
    echo "Error: STORAGE_BACKEND must be 'seaweedfs' (bundled) or 's3' (an external store), got '${backend}'" >&2
    return 1
  fi
  if [[ ! "$endpoint" =~ ^(https?)://([A-Za-z0-9._-]+)(:([0-9]{1,5}))?/?$ ]] \
    || { [ -n "${BASH_REMATCH[4]}" ] && { ((10#${BASH_REMATCH[4]} < 1)) || ((10#${BASH_REMATCH[4]} > 65535)); }; }; then
    echo "Error: S3_ENDPOINT must be an http:// or https:// URL with a host and optional port, got '${endpoint}'" >&2
    return 1
  fi
  scheme="${BASH_REMATCH[1]}"
  host="$(printf '%s' "${BASH_REMATCH[2]}" | tr '[:upper:]' '[:lower:]')"
  port="${BASH_REMATCH[4]}"
  if [ "$backend" = seaweedfs ]; then
    if [ "$host" != seaweedfs ]; then
      echo "Error: STORAGE_BACKEND=seaweedfs is the bundled store: S3_ENDPOINT must be http://seaweedfs:8333 (set STORAGE_BACKEND=s3 for an external store)" >&2
      return 1
    fi
    STORAGE_SEAWEEDFS=true
    export S3_PROXY_URL="" EGRESS_PROXY_STORAGE_ALLOW=""
    export_s3_service_keys "$env_file" "$backend"
    return 0
  fi
  if [ "$host" = seaweedfs ]; then
    echo "Error: STORAGE_BACKEND=s3 is an external store: set S3_ENDPOINT to its URL" >&2
    return 1
  fi
  STORAGE_SEAWEEDFS=false
  export_s3_service_keys "$env_file" "$backend"
  password="${EGRESS_PROXY_STORAGE_PASSWORD:-}"
  [ -n "$password" ] || password="$(env_file_value "$env_file" EGRESS_PROXY_STORAGE_PASSWORD)"
  export S3_PROXY_URL="http://storage:$(url_encode "$password")@egress-proxy:${STORAGE_PROXY_PORT}"
  if [ -z "${EGRESS_PROXY_STORAGE_ALLOW:-}" ] && [ -z "$(env_file_value "$env_file" EGRESS_PROXY_STORAGE_ALLOW)" ]; then
    export EGRESS_PROXY_STORAGE_ALLOW="$host"
  fi
  if [ -z "${EGRESS_PROXY_STORAGE_PORTS:-}" ] && [ -z "$(env_file_value "$env_file" EGRESS_PROXY_STORAGE_PORTS)" ]; then
    if [ -z "$port" ]; then
      port=443
      [ "$scheme" = https ] || port=80
    fi
    export EGRESS_PROXY_STORAGE_PORTS="$port"
  fi
}

# stop/clean: throwaway values for the required settings that have none (compose interpolates the whole file even for
# `down`). Takes required_compose_settings' entries: NAME: must not be empty, NAME (${NAME?...}) must only be present.
# Usage: export_placeholders_for_compose_down ENV_FILE ENTRY...
export_placeholders_for_compose_down() {
  local env_file=$1 entry name
  shift
  for entry in "$@"; do
    name="${entry%:}"
    if [[ "$entry" == *: ]]; then
      [ -n "${!name:-}" ] && continue
      [ -f "$env_file" ] && [ -n "$(env_file_value "$env_file" "$name")" ] && continue
    else
      [ -n "${!name+x}" ] && continue
      [ -f "$env_file" ] && grep -qE "^[[:space:]]*${name}=" "$env_file" && continue
    fi
    # Ports, CPU and memory limits must still parse (compose checks them even for `down`)
    case "$name" in
      *_PORT) export "${name}=0" ;;
      *_CPUS) export "${name}=1" ;;
      *_MEMORY) export "${name}=1g" ;;
      # A volume source: the named volume compose.yaml declares for it
      MOUNTED_CONTAINER_PATH) export "${name}=empty-mounted-containers" ;;
      # A bind mount's source: a path, since a bare name is a named volume
      LITELLM_CONFIG_FILE) export "${name}=./unused-by-compose-down" ;;
      *) export "${name}=unused-by-compose-down" ;;
    esac
  done
}
