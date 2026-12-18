#!/bin/bash

# Helper script to manage development and production Docker Compose services.

# Exit on any error, and on unset variables.
set -euo pipefail

# The nemesis CLI (projects/cli, `nemesis start|stop|clean`) will replace this script.
# Print the deprecation banner to stderr on entry and exit so it stays separate from stdout.
# --env-file is left out of the suggested command: the CLI has no such option.
declare -a DEPRECATED_ARGV=()
declare -a DEPRECATED_CLEAN_ARGV=()
deprecated_skip=false
deprecated_clear=false
for deprecated_arg in "$@"; do
  if $deprecated_skip; then
    deprecated_skip=false
  elif [ "$deprecated_arg" = "--env-file" ]; then
    deprecated_skip=true
  elif [ "$deprecated_arg" = "--clear-volumes" ]; then
    deprecated_clear=true
  elif [[ "$deprecated_arg" != --env-file=* ]]; then
    DEPRECATED_ARGV+=("$deprecated_arg")
    [ "$deprecated_arg" = "--build" ] || DEPRECATED_CLEAN_ARGV+=("$deprecated_arg")
  fi
done
DEPRECATED_ARGS="${DEPRECATED_ARGV[*]:-start prod}"
deprecation_banner() {
  local command="uv run nemesis ${DEPRECATED_ARGS}"
  if $deprecated_clear && [ "${DEPRECATED_CLEAN_ARGV[0]:-}" = "start" ]; then
    command="uv run nemesis clean ${DEPRECATED_CLEAN_ARGV[*]:1} && ${command}"
  fi
  cat >&2 << EOF
##############################################################################################################
#
#  DEPRECATED: tools/nemesis-ctl.sh will be replaced by the nemesis CLI in a future release.
#  CLI equivalent: (cd projects/cli && ${command})
#
##############################################################################################################
EOF
}
deprecation_banner
echo >&2
trap 'echo >&2; deprecation_banner' EXIT

# --- Functions ---
usage() {
  cat << EOF
Helper script to manage development and production services.

Usage: $0 <action> <environment> [options] [service...]

Actions:
  start           Build (optional) and start services in the background. Dev also runs \`docker compose watch\` in
                  the background, which rebuilds a service when its dependencies or Dockerfile change.
  stop            Stop and remove services (containers and networks).
  clean           Stop and remove services AND delete associated data volumes.

Services:
  Compose service names (web-api, frontend, file-enrichment, ...), among the options in any order. With none, the
  action covers every service. With some, only those and their companions (each one's Dapr sidecar, <name>-dapr,
  and file-enrichment's replicas): start builds (with --build) and (re)creates them, and compose starts the services
  they depend on if they aren't running; stop removes their containers; clean removes their containers and the named
  volumes no other service uses (whatever its profile). The other services are left as they are.

Environments:
  dev             Development environment.
  prod            Production environment.

Options:
  --build         Build images before starting (not for 'stop' or 'clean' actions).
  --clear-volumes Delete data volumes as 'clean' does before starting (start only).
  --monitoring    Enable the monitoring profile (Grafana, Prometheus).
  --llm           Enable the LLM services profile.
  --seed          dev start only: write an account per role, its name as its password (admin:admin, ...).
  --env-file PATH Read the settings from PATH instead of the checkout's .env (default: \$NEMESIS_ENV_FILE, else
                  .env); a relative PATH is taken from the current directory. May go anywhere on the command line.

Examples:
  # Start production services with monitoring
  $0 start prod --monitoring

  # Stop all production services that were started with the monitoring profile
  $0 stop prod --monitoring

  # Stop services and remove all associated data volumes for the dev environment
  $0 clean dev

  # Delete development data volumes and start with fresh ones
  $0 start dev --clear-volumes

  # Build and start all development services
  $0 start dev --build

  # Start development services with an account per role (admin:admin, support:support, ..., lead:lead)
  $0 start dev --seed

  # Rebuild and recreate only the frontend
  $0 start prod --build frontend

  # Stop web-api and its Dapr sidecar
  $0 stop prod web-api
EOF
  exit 1
}

# --- Configuration ---
SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
# Assuming this script lives in a subdirectory like 'scripts/'
COMPOSE_DIR="$( dirname "$SCRIPT_DIR" )"

# --- Argument Parsing ---
# The settings file: --env-file PATH (anywhere on the command line), else $NEMESIS_ENV_FILE, else the checkout's .env
ENV_FILE_ARG="${NEMESIS_ENV_FILE:-}"
declare -a ARGS=()
while [[ "$#" -gt 0 ]]; do
  case $1 in
    --env-file)
      if [[ "$#" -lt 2 || -z "$2" ]]; then
        echo "Error: --env-file needs a path." >&2
        exit 1
      fi
      ENV_FILE_ARG=$2
      shift 2
      ;;
    --env-file=*)
      ENV_FILE_ARG=${1#--env-file=}
      if [ -z "$ENV_FILE_ARG" ]; then
        echo "Error: --env-file needs a path." >&2
        exit 1
      fi
      shift
      ;;
    *) ARGS+=("$1"); shift ;;
  esac
done
set -- ${ARGS[@]+"${ARGS[@]}"}

if [[ $# -lt 2 ]]; then
  echo "Error: Missing required arguments." >&2
  echo "" >&2
  usage
fi

ACTION=$1
shift
ENVIRONMENT=$1
shift

# Validate action
if [[ "$ACTION" != "start" && "$ACTION" != "stop" && "$ACTION" != "clean" ]]; then
  echo "Error: Invalid action '$ACTION'. Must be 'start', 'stop', or 'clean'." >&2
  echo "" >&2
  usage
fi

# Validate environment
if [[ "$ENVIRONMENT" != "dev" && "$ENVIRONMENT" != "prod" ]]; then
  echo "Error: Invalid environment '$ENVIRONMENT'. Must be 'dev' or 'prod'." >&2
  echo "" >&2
  usage
fi

BUILD=false
CLEAR_VOLUMES=false
MONITORING=false
LLM=false
SEED=false
# The services named (none: every service)
declare -a SERVICES=()

# Parse optional flags and service names
while [[ "$#" -gt 0 ]]; do
  case $1 in
    --build) BUILD=true; shift ;;
    --clear-volumes) CLEAR_VOLUMES=true; shift ;;
    --monitoring) MONITORING=true; shift ;;
    --llm) LLM=true; shift ;;
    --seed) SEED=true; shift ;;
    -*) echo "Unknown option: $1" >&2; echo "" >&2; usage ;;
    *) SERVICES+=("$1"); shift ;;
  esac
done

# Validate flag combinations
if ( [ "$ACTION" = "stop" ] || [ "$ACTION" = "clean" ] ) && [ "$BUILD" = "true" ]; then
  echo "Error: The --build flag cannot be used with the 'stop' or 'clean' actions." >&2
  exit 1
fi
if [ "$ACTION" != "start" ] && [ "$CLEAR_VOLUMES" = "true" ]; then
  echo "Error: The --clear-volumes flag can only be used with the 'start' action." >&2
  exit 1
fi
if [ "$SEED" = "true" ] && { [ "$ACTION" != "start" ] || [ "$ENVIRONMENT" != "dev" ]; }; then
  echo "Error: The --seed flag can only be used with 'start dev'." >&2
  exit 1
fi

# An alternate env file (relative to the caller's directory) must exist for every action; compose reads it in place of
# the checkout's .env. Without one, ENV_FILE is .env in COMPOSE_DIR and compose reads it by default.
declare -a COMPOSE_ENV_FILE_ARGS=()
if [ -n "$ENV_FILE_ARG" ]; then
  [[ "$ENV_FILE_ARG" == /* ]] || ENV_FILE_ARG="${PWD}/${ENV_FILE_ARG}"
  if [ ! -f "$ENV_FILE_ARG" ]; then
    echo "Error: Configuration file '${ENV_FILE_ARG}' not found (from --env-file or NEMESIS_ENV_FILE)." >&2
    echo "Create it by copying env.example from ${COMPOSE_DIR}, then review and customize its variables." >&2
    exit 1
  fi
  ENV_FILE=$ENV_FILE_ARG
  COMPOSE_ENV_FILE_ARGS=("--env-file" "$ENV_FILE")
else
  ENV_FILE=.env
fi

# --- Main Logic ---
cd "${COMPOSE_DIR}"

# --- Pre-flight Checks (only for 'start' action) ---
if [ "$ACTION" = "start" ]; then
  if [ ! -f "$ENV_FILE" ]; then
    echo "Error: Configuration file '.env' not found in ${COMPOSE_DIR}" >&2
    echo "Please create one by copying the example file:" >&2
    echo "" >&2
    echo "  cp env.example .env" >&2
    echo "" >&2
    echo "Then, review and customize the variables within it before running this script again." >&2
    exit 1
  fi
fi

# --- Secrets ---
# shellcheck source=lib/env_secrets.sh
source "${SCRIPT_DIR}/lib/env_secrets.sh"
# shellcheck source=lib/tls_cert.sh
source "${SCRIPT_DIR}/lib/tls_cert.sh"
# shellcheck source=lib/dapr_pki.sh
source "${SCRIPT_DIR}/lib/dapr_pki.sh"
# Egress proxy users, one per client role (infra/egress-proxy/entrypoint.sh)
EGRESS_PROXY_PASSWORDS=(EGRESS_PROXY_LLM_PASSWORD EGRESS_PROXY_ALERTING_PASSWORD EGRESS_PROXY_TITUS_PASSWORD
  EGRESS_PROXY_SYMBOLS_PASSWORD EGRESS_PROXY_SSO_PASSWORD EGRESS_PROXY_CONNECTORS_PASSWORD
  EGRESS_PROXY_STORAGE_PASSWORD)
# The database roles' passwords compose puts in a postgresql:// URL (like nemesis_cli/ctl/compose.py DB_URL_PASSWORDS)
DB_URL_PASSWORDS=(NEMESIS_AGENTS_DB_PASSWORD NEMESIS_HASURA_DB_PASSWORD NEMESIS_LITELLM_DB_PASSWORD
  NEMESIS_PHOENIX_DB_PASSWORD NEMESIS_DAPR_DB_PASSWORD NEMESIS_EXPORTER_DB_PASSWORD)
# The bundled SeaweedFS's compose profile: start runs it only for STORAGE_BACKEND=seaweedfs (export_storage_environment);
# stop and clean always include it, so its containers and volume go whichever backend was used
STORAGE_SEAWEEDFS=true
# PII detection's model service (compose's pii profile): start runs it only for ENABLE_PII_DETECTION=true; stop and
# clean always include it
PII_MODEL=true
# The OCR languages service (compose's ocr profile): start runs it only when OCR is on (TIKA_USE_OCR non-empty) and
# TIKA_OCR_LANGUAGES names a language other than English; stop and clean always include it
OCR_LANGUAGES=true
# folder-watcher, the mounted folder's (compose's mounted-containers profile): start runs it only for
# ENABLE_MOUNTED_CONTAINERS=true; stop and clean always include it
MOUNTED_CONTAINERS=true
if [ "$ACTION" = "start" ]; then
  # env.example's secrets are <N_CHAR_RANDOM_STRING> placeholders: replace them with random values, saved in .env
  # (a settings file from an older release lacks the generated secrets added since: append those first)
  add_missing_generated_secrets "$ENV_FILE" env.example || exit 1
  fill_random_placeholders "$ENV_FILE" || exit 1
  # Every setting compose needs must be in .env: there are no hidden defaults
  check_required_settings "$ENV_FILE" compose.yaml || exit 1
  # Compose appends paths to NEMESIS_URL (GF_SERVER_ROOT_URL is ${NEMESIS_URL}grafana), so it must end in "/"
  nemesis_url="${NEMESIS_URL:-$(env_file_value "$ENV_FILE" NEMESIS_URL)}"
  if [[ "$nemesis_url" != */ ]]; then
    echo "Error: NEMESIS_URL must end in '/', got '$nemesis_url' (e.g. https://nemesis.example.com:7443/)." >&2
    exit 1
  fi
  # The object store: the bundled SeaweedFS, or an external store through the egress proxy's storage listener
  export_storage_environment "$ENV_FILE" || exit 1
  pii_detection="${ENABLE_PII_DETECTION:-$(env_file_value "$ENV_FILE" ENABLE_PII_DETECTION)}"
  [ "$(printf '%s' "$pii_detection" | tr '[:upper:]' '[:lower:]')" = "true" ] || PII_MODEL=false
  use_ocr="${TIKA_USE_OCR-$(env_file_value "$ENV_FILE" TIKA_USE_OCR)}"
  ocr_languages="${TIKA_OCR_LANGUAGES:-$(env_file_value "$ENV_FILE" TIKA_OCR_LANGUAGES)}"
  if [ -z "$use_ocr" ] || [ -z "$(printf '%s' "$ocr_languages" | tr '+' ' ' | tr -s ' ' '\n' | grep -vx 'eng' | grep .)" ]; then
    OCR_LANGUAGES=false
  fi
  mounted_containers="${ENABLE_MOUNTED_CONTAINERS:-$(env_file_value "$ENV_FILE" ENABLE_MOUNTED_CONTAINERS)}"
  [ "$(printf '%s' "$mounted_containers" | tr '[:upper:]' '[:lower:]')" = "true" ] || MOUNTED_CONTAINERS=false
  warn_if_env_file_shared "$ENV_FILE"
  export_url_encoded_credentials "$ENV_FILE" POSTGRES_USER POSTGRES_PASSWORD RABBITMQ_USER RABBITMQ_PASSWORD \
    "${EGRESS_PROXY_PASSWORDS[@]}" "${DB_URL_PASSWORDS[@]}" || exit 1
  # A self-signed certificate per deployment (none ships with Nemesis); your own server.crt/server.key is kept
  ensure_tls_certificate infra/traefik/certs "$ENV_FILE" || exit 1
  export_tls_certificate_fingerprint infra/traefik/certs
  # The Dapr sidecars' CA and per-app tokens (Sentry signs each sidecar's mTLS certificate for its own app ID)
  ensure_dapr_pki infra/dapr/pki || exit 1
  export_dapr_trust_anchors infra/dapr/pki
else
  # stop/clean never generate or write secrets, and don't need the URL-encoded credentials, which only matter
  # to running services.
  # `down` still interpolates the compose file, so supply throwaway values for the required settings that
  # .env doesn't have.
  # shellcheck disable=SC2046  # one name per word
  export_placeholders_for_compose_down "$ENV_FILE" $(required_compose_settings compose.yaml)
fi

# --- Build Command ---
# An alternate env file replaces compose's default .env (the dev watcher's command starts the same way)
declare -a DOCKER_CMD=("docker" "compose" ${COMPOSE_ENV_FILE_ARGS[@]+"${COMPOSE_ENV_FILE_ARGS[@]}"})
declare -a ENV_VARS=()

# 1. Handle Profiles and associated Environment Variables
if [ "$MONITORING" = "true" ]; then
  ENV_VARS+=("NEMESIS_MONITORING=enabled")
  DOCKER_CMD+=("--profile" "monitoring")
fi

if [ "$LLM" = "true" ]; then
  ENV_VARS+=("NEMESIS_LLM=enabled")
  DOCKER_CMD+=("--profile" "llm")
  # PHOENIX_ENABLED comes from the environment or .env, like every setting; checked on start only (stop/clean supply
  # a throwaway value for every required setting .env lacks)
  phoenix_enabled="${PHOENIX_ENABLED:-$(env_file_value "$ENV_FILE" PHOENIX_ENABLED)}"
  if [ "$ACTION" = "start" ] && [ "$phoenix_enabled" != "true" ] && [ "$phoenix_enabled" != "false" ]; then
    echo "Error: PHOENIX_ENABLED must be 'true' or 'false', got '$phoenix_enabled'." >&2
    exit 1
  fi
  # LiteLLM's config file (relative to this directory) must exist: a local one is gitignored (docs/agents.md)
  litellm_config="${LITELLM_CONFIG_FILE:-$(env_file_value "$ENV_FILE" LITELLM_CONFIG_FILE)}"
  if [ "$ACTION" = "start" ] && [ -n "$litellm_config" ] && [ ! -f "$litellm_config" ]; then
    echo "Error: LiteLLM's config file ${litellm_config} (LITELLM_CONFIG_FILE) does not exist." >&2
    echo "To chain to another LiteLLM, copy infra/litellm/config.upstream.example.yml to it (docs/agents.md)." >&2
    exit 1
  fi
fi

# The development accounts (web-api reads it only in the dev environment's compose file)
if [ "$SEED" = "true" ]; then
  ENV_VARS+=("NEMESIS_DEV_ACCOUNTS=true")
fi

if [ "$STORAGE_SEAWEEDFS" = "true" ]; then
  DOCKER_CMD+=("--profile" "seaweedfs")
fi

if [ "$PII_MODEL" = "true" ]; then
  DOCKER_CMD+=("--profile" "pii")
fi

if [ "$OCR_LANGUAGES" = "true" ]; then
  DOCKER_CMD+=("--profile" "ocr")
fi

if [ "$MOUNTED_CONTAINERS" = "true" ]; then
  DOCKER_CMD+=("--profile" "mounted-containers")
fi

# 2. Handle Environment-specific files
if [ "$ENVIRONMENT" = "prod" ]; then
  DOCKER_CMD+=("-f" "compose.yaml")
  # Production build file is only needed for a build+start command
  if [ "$ACTION" = "start" ] && [ "$BUILD" = "true" ]; then
    DOCKER_CMD+=("-f" "compose.prod.build.yaml")
  fi
else
  # Always build in dev environment to catch local changes.
  # This only affects the `start` action, as validated earlier.
  BUILD=true
fi

# The compose command without its action: the dev watcher runs with the same profiles
declare -a COMPOSE_BASE_CMD=("${DOCKER_CMD[@]}")

# --- Services ---
# The output of a read-only compose command (config). Required settings without a value get throwaway values in a
# subshell: only the services and volumes are read. Usage: compose_query ARG...
compose_query() {
  (
    # shellcheck disable=SC2046  # one name per word
    export_placeholders_for_compose_down "$ENV_FILE" $(required_compose_settings compose.yaml)
    [ ${#ENV_VARS[@]} -eq 0 ] || export "${ENV_VARS[@]}"
    "$@"
  ) || {
    echo "Error: \`docker compose config\` failed: the services could not be listed." >&2
    return 1
  }
}

# Each named service followed by its companions, in the order compose lists the defined ones (DEFINED, one per line):
# its Dapr sidecar (NAME-dapr), which runs in its network namespace (network_mode: service:NAME) and must be recreated
# and stopped with it, and its replicas with theirs (NAME-2, NAME-2-dapr, ...: file-enrichment's, which the nemesis CLI
# adds). Like nemesis_cli/ctl/compose.py select_services. Usage: select_services DEFINED NAME...
select_services() {
  local defined=$1 name service
  shift
  local -a unknown=() selected=()
  for name in "$@"; do
    grep -qxF -- "$name" <<< "$defined" || unknown+=("$name")
  done
  if [ ${#unknown[@]} -gt 0 ]; then
    local valid
    valid=$(LC_ALL=C sort <<< "$defined" | paste -sd, - | sed 's/,/, /g')
    echo "Error: Unknown service(s): $(printf '%s\n' "${unknown[@]}" | paste -sd, - | sed 's/,/, /g'). The services" \
      "of this environment and profiles (a profile's services need its flag, e.g. --monitoring): ${valid}" >&2
    return 1
  fi
  local replica
  for name in "$@"; do
    [[ " ${selected[*]-} " == *" $name "* ]] || selected+=("$name")
    while IFS= read -r service; do
      # NAME-dapr, NAME-<n> or NAME-<n>-dapr
      [[ "$service" == "$name"-* ]] || continue
      replica=${service#"$name"-}
      replica=${replica%-dapr}
      [[ "$service" == "$name"-dapr || "$replica" =~ ^[0-9]+$ ]] || continue
      [[ " ${selected[*]-} " == *" $service "* ]] || selected+=("$service")
    done <<< "$defined"
  done
  printf '%s\n' "${selected[@]}"
}

# The named volumes (their full names, sorted) only the services given use, of every service in a compose config
# (\`docker compose config\`'s YAML on stdin, with every profile); external volumes and those no service uses are left
# out. Like nemesis_cli/ctl/compose.py owned_volumes. Usage: owned_volumes SERVICE... < CONFIG
owned_volumes() {
  awk -v selected=" $* " '
    function unquote(s) { gsub(/^"|"$/, "", s); return s }
    function key(line) { sub(/^ */, "", line); sub(/:.*$/, "", line); return unquote(line) }
    /^[^ #]/ { top = key($0); service = ""; in_volumes = 0; next }
    top == "services" && /^  [^ ]/ { service = key($0); in_volumes = 0; next }
    top == "services" && /^    [^ ]/ { in_volumes = (key($0) == "volumes"); next }
    top == "services" && in_volumes && /^      - / { type = "" }
    top == "services" && in_volumes && /^      - type: / { type = unquote($3); next }
    top == "services" && in_volumes && /^        source: / && type == "volume" {
      source = unquote($2)
      if (index(selected, " " service " ") == 0) shared[source] = 1
      used[source] = 1
      next
    }
    top == "volumes" && /^  [^ ]/ { volume = key($0); names[volume] = volume; next }
    top == "volumes" && /^    name: / { names[volume] = unquote($2); next }
    top == "volumes" && /^    external: true/ { external[volume] = 1; next }
    END {
      for (volume in names) if (used[volume] && !shared[volume] && !external[volume]) print names[volume]
    }
  ' | LC_ALL=C sort
}

if [ ${#SERVICES[@]} -gt 0 ]; then
  DEFINED_SERVICES=$(compose_query "${DOCKER_CMD[@]}" config --services) || exit 1
  SELECTED=$(select_services "$DEFINED_SERVICES" "${SERVICES[@]}") || exit 1
  SERVICES=()
  while IFS= read -r service; do SERVICES+=("$service"); done <<< "$SELECTED"
  echo "Services: $(printf '%s\n' "${SERVICES[@]}" | paste -sd, - | sed 's/,/, /g')"
fi
# For scoped cleanup, find the named volumes only the selected services use across all profiles.
declare -a OWNED_VOLUMES=()
if { [ "$ACTION" = "clean" ] || [ "$CLEAR_VOLUMES" = "true" ]; } && [ ${#SERVICES[@]} -gt 0 ]; then
  COMPOSE_CONFIG=$(compose_query "${DOCKER_CMD[@]:0:2}" --profile '*' "${DOCKER_CMD[@]:2}" config) || exit 1
  OWNED=$(owned_volumes "${SERVICES[@]}" <<< "$COMPOSE_CONFIG")
  [ -z "$OWNED" ] || while IFS= read -r volume; do OWNED_VOLUMES+=("$volume"); done <<< "$OWNED"
fi

# 3. Handle Action
if [ "$ACTION" = "start" ]; then
  echo "--- Preparing to Start Services for '$ENVIRONMENT' environment ---"

  # Generate version.json for local builds
  echo "Generating version information..."
  "${SCRIPT_DIR}/generate-version.sh" "${COMPOSE_DIR}/version.json" "local"
  # Dev mounts the repo-root file; prod builds get it as the frontend's VERSION_JSON build arg
  NEMESIS_VERSION_JSON="$(cat "${COMPOSE_DIR}/version.json")"
  export NEMESIS_VERSION_JSON

  if [ "$BUILD" = "true" ]; then
    # The python base images (compose.base.yaml) build as part of this: the build files include them
    DOCKER_CMD+=("up" "--build" "-d")
  else
    DOCKER_CMD+=("up" "-d")
  fi
  # Removes containers of services this start doesn't define, such as file-enrichment replicas
  # (file-enrichment-2, ...) an earlier `nemesis start` ran. Not when only some services are named: those commands
  # leave every other container alone.
  [ ${#SERVICES[@]} -gt 0 ] || DOCKER_CMD+=("--remove-orphans")

elif [ "$ACTION" = "stop" ]; then
  echo "--- Preparing to Stop Services for '$ENVIRONMENT' environment ---"
  # --remove-orphans also stops containers of services these compose files don't define, such as the
  # file-enrichment replicas `nemesis start` adds through its own compose override (not when services are named)
  DOCKER_CMD+=("down")
  [ ${#SERVICES[@]} -gt 0 ] || DOCKER_CMD+=("--remove-orphans")
fi
DOCKER_CMD+=(${SERVICES[@]+"${SERVICES[@]}"})

# --- The dev watcher ---
# `docker compose watch` (compose.override.yaml's develop.watch rules) in the background after a dev start; every
# start, stop and clean ends the one an earlier dev start left. Its pid and log are kept per checkout where the nemesis
# CLI keeps its state, so either tool ends the other's watcher.
if command -v sha256sum >/dev/null 2>&1; then
  checkout_key=$(pwd -P | tr -d '\n' | sha256sum | cut -c1-12)
else
  checkout_key=$(pwd -P | tr -d '\n' | shasum -a 256 | cut -c1-12)
fi
WATCH_STATE_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/nemesis/deployments/${checkout_key}"
WATCH_PID_FILE="${WATCH_STATE_DIR}/dev-watch.pid"
WATCH_LOG_FILE="${WATCH_STATE_DIR}/dev-watch.log"

stop_dev_watch() {
  local pid
  pid=$(cat "$WATCH_PID_FILE" 2>/dev/null) || return 0
  rm -f "$WATCH_PID_FILE"
  # 0 and 1 are never the watcher (kill 0 would signal this script's own group)
  [[ "$pid" =~ ^[0-9]+$ ]] && [ "$pid" -gt 1 ] || return 0
  # Only the watcher a dev start ran: the pid may belong to another process by now
  case "$(ps -o command= -p "$pid" 2>/dev/null)" in
    *compose*watch*) kill "$pid" 2>/dev/null || true ;;
  esac
}

start_dev_watch() {
  mkdir -p "$WATCH_STATE_DIR"
  local -a watch_cmd=("${COMPOSE_BASE_CMD[@]}" "watch" "--no-up")
  [ ${#ENV_VARS[@]} -eq 0 ] || watch_cmd=("env" "${ENV_VARS[@]}" "${watch_cmd[@]}")
  nohup "${watch_cmd[@]}" >"$WATCH_LOG_FILE" 2>&1 </dev/null &
  echo $! >"$WATCH_PID_FILE"
  echo "Watching for dependency changes in the background (log: ${WATCH_LOG_FILE}); stop or clean ends it."
}

# Every start, and every stop and clean of all services, ends the watcher an earlier dev start left
if [ "$ACTION" = "start" ] || [ ${#SERVICES[@]} -eq 0 ]; then
  stop_dev_watch
fi

run_compose() {
  echo
  echo "Running command:"
  (
    [ ${#ENV_VARS[@]} -eq 0 ] || export "${ENV_VARS[@]}"
    set -x # Print the exact command before executing it.
    "$@"
  )
}

clean_volumes() {
  local -a clean_cmd=("${COMPOSE_BASE_CMD[@]}")
  echo "--- Preparing to Clean Services and Volumes for '$ENVIRONMENT' environment ---"
  if [ ${#SERVICES[@]} -eq 0 ]; then
    # Include built-in services whose profiles may have been enabled on a previous start.
    [ "$STORAGE_SEAWEEDFS" = "true" ] || clean_cmd+=("--profile" "seaweedfs")
    [ "$PII_MODEL" = "true" ] || clean_cmd+=("--profile" "pii")
    [ "$OCR_LANGUAGES" = "true" ] || clean_cmd+=("--profile" "ocr")
    [ "$MOUNTED_CONTAINERS" = "true" ] || clean_cmd+=("--profile" "mounted-containers")
    run_compose "${clean_cmd[@]}" down --volumes --remove-orphans
    return
  fi

  # Remove their containers and anonymous volumes. Named volumes can be shared with other services.
  run_compose "${clean_cmd[@]}" rm --stop --force --volumes "${SERVICES[@]}"
  if [ ${#OWNED_VOLUMES[@]} -gt 0 ]; then
    # --force: one never created is no error; one a container still uses is.
    (
      set -x
      docker volume rm --force "${OWNED_VOLUMES[@]}"
    )
  else
    echo "No named volume belongs to these services alone; none removed."
  fi
}

# --- Execute Command ---
if [ "$ACTION" = "clean" ] || [ "$CLEAR_VOLUMES" = "true" ]; then
  clean_volumes
fi
if [ "$ACTION" = "start" ]; then
  if [ "$BUILD" = "true" ]; then
    echo "Building and starting services..."
  else
    echo "Starting services..."
  fi
fi
if [ "$ACTION" != "clean" ]; then
  run_compose "${DOCKER_CMD[@]}"
fi

echo
if [ "$ACTION" = "start" ] && [ "$ENVIRONMENT" = "dev" ]; then
  start_dev_watch
fi
if [ "$ACTION" = "start" ]; then
  echo "Services are up and running."
elif [ "$ACTION" = "clean" ]; then
  echo "Services, containers, and volumes have been stopped and removed."
else
  echo "Services and containers have been stopped and removed."
fi
