#!/bin/bash

# Helper script to manage development and production Docker Compose services.

# Exit on any error, and on unset variables.
set -euo pipefail

# Deprecated: the nemesis CLI (projects/cli, `nemesis start|stop|clean`) takes the same arguments and will replace
# this script. Shown first and again when the script exits (however it exits), on stderr so it never mixes with
# output a caller parses.
# --env-file is left out of the suggested command: the CLI has no such option.
declare -a DEPRECATED_ARGV=()
deprecated_skip=false
for deprecated_arg in "$@"; do
  if $deprecated_skip; then
    deprecated_skip=false
  elif [ "$deprecated_arg" = "--env-file" ]; then
    deprecated_skip=true
  elif [[ "$deprecated_arg" != --env-file=* ]]; then
    DEPRECATED_ARGV+=("$deprecated_arg")
  fi
done
DEPRECATED_ARGS="${DEPRECATED_ARGV[*]:-start prod}"
deprecation_banner() {
  cat >&2 << EOF
##############################################################################################################
#
#  DEPRECATED: tools/nemesis-ctl.sh will be replaced by the nemesis CLI in a future release.
#  It takes the same arguments: (cd projects/cli && uv run nemesis ${DEPRECATED_ARGS})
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

Usage: $0 <action> <environment> [options]

Actions:
  start           Build (optional) and start services in the background. Dev also runs \`docker compose watch\` in
                  the background, which rebuilds a service when its dependencies or Dockerfile change.
  stop            Stop and remove services (containers and networks).
  clean           Stop and remove services AND delete associated data volumes.

Environments:
  dev             Development environment.
  prod            Production environment.

Options:
  --build         Build images before starting (not for 'stop' or 'clean' actions).
  --monitoring    Enable the monitoring profile (Grafana, Prometheus).
  --llm           Enable the LLM services profile.
  --env-file PATH Read the settings from PATH instead of the checkout's .env (default: \$NEMESIS_ENV_FILE, else
                  .env); a relative PATH is taken from the current directory. May go anywhere on the command line.

Examples:
  # Start production services with monitoring
  $0 start prod --monitoring

  # Stop all production services that were started with the monitoring profile
  $0 stop prod --monitoring

  # Stop services and remove all associated data volumes for the dev environment
  $0 clean dev

  # Build and start all development services
  $0 start dev --build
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
MONITORING=false
LLM=false

# Parse optional flags
while [[ "$#" -gt 0 ]]; do
  case $1 in
    --build) BUILD=true; shift ;;
    --monitoring) MONITORING=true; shift ;;
    --llm) LLM=true; shift ;;
    *) echo "Unknown option: $1" >&2; echo "" >&2; usage ;;
  esac
done

# Validate flag combinations
if ( [ "$ACTION" = "stop" ] || [ "$ACTION" = "clean" ] ) && [ "$BUILD" = "true" ]; then
  echo "Error: The --build flag cannot be used with the 'stop' or 'clean' actions." >&2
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
# The bundled SeaweedFS's compose profile: start runs it only for STORAGE_BACKEND=seaweedfs (export_storage_environment);
# stop and clean always include it, so its containers and volume go whichever backend was used
STORAGE_SEAWEEDFS=true
# PII detection's model service (compose's pii profile): start runs it only for ENABLE_PII_DETECTION=true; stop and
# clean always include it
PII_MODEL=true
# The OCR languages service (compose's ocr profile): start runs it only when OCR is on (TIKA_USE_OCR non-empty) and
# TIKA_OCR_LANGUAGES names a language other than English; stop and clean always include it
OCR_LANGUAGES=true
if [ "$ACTION" = "start" ]; then
  # env.example's secrets are <N_CHAR_RANDOM_STRING> placeholders: replace them with random values, saved in .env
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
  warn_if_env_file_shared "$ENV_FILE"
  export_url_encoded_credentials "$ENV_FILE" POSTGRES_USER POSTGRES_PASSWORD RABBITMQ_USER RABBITMQ_PASSWORD \
    "${EGRESS_PROXY_PASSWORDS[@]}" || exit 1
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
    echo "Building and starting services..."
    DOCKER_CMD+=("up" "--build" "-d")
  else
    echo "Starting services..."
    DOCKER_CMD+=("up" "-d")
  fi
  # Removes containers of services this start doesn't define, such as file-enrichment replicas
  # (file-enrichment-2, ...) an earlier `nemesis start` ran
  DOCKER_CMD+=("--remove-orphans")

elif [ "$ACTION" = "stop" ]; then
  echo "--- Preparing to Stop Services for '$ENVIRONMENT' environment ---"
  # --remove-orphans also stops containers of services these compose files don't define, such as the
  # file-enrichment replicas `nemesis start` adds through its own compose override
  DOCKER_CMD+=("down" "--remove-orphans")

elif [ "$ACTION" = "clean" ]; then
  echo "--- Preparing to Clean Services and Volumes for '$ENVIRONMENT' environment ---"
  # The --volumes flag removes named volumes defined in the compose file.
  DOCKER_CMD+=("down" "--volumes" "--remove-orphans")
fi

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

stop_dev_watch

# --- Execute Command ---
echo
echo "Running command:"

# Build final command with environment variables if needed
if [ ${#ENV_VARS[@]} -gt 0 ]; then
  FINAL_CMD=("env" "${ENV_VARS[@]}" "${DOCKER_CMD[@]}")
else
  FINAL_CMD=("${DOCKER_CMD[@]}")
fi

(
  set -x # This makes the shell print the exact command before executing it.
  "${FINAL_CMD[@]}"
)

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
