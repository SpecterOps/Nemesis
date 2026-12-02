#!/bin/bash

# Helper script to manage development and production Docker Compose services.

# Exit on any error, and on unset variables.
set -euo pipefail

# Deprecated: the nemesis CLI (projects/cli, `nemesis start|stop|clean`) takes the same arguments and will replace
# this script. Shown first and again when the script exits (however it exits), on stderr so it never mixes with
# output a caller parses.
DEPRECATED_ARGS="${*:-start prod}"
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
  start           Build (optional) and start services in the background.
  stop            Stop and remove services (containers and networks).
  clean           Stop and remove services AND delete associated data volumes.

Environments:
  dev             Development environment.
  prod            Production environment.

Options:
  --build         Build images before starting (not for 'stop' or 'clean' actions).
  --monitoring    Enable the monitoring profile (Grafana, Prometheus).
  --jupyter       Enable the Jupyter profile.
  --llm           Enable the LLM services profile.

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
JUPYTER=false
LLM=false

# Parse optional flags
while [[ "$#" -gt 0 ]]; do
  case $1 in
    --build) BUILD=true; shift ;;
    --monitoring) MONITORING=true; shift ;;
    --jupyter) JUPYTER=true; shift ;;
    --llm) LLM=true; shift ;;
    *) echo "Unknown option: $1" >&2; echo "" >&2; usage ;;
  esac
done

# Validate flag combinations
if ( [ "$ACTION" = "stop" ] || [ "$ACTION" = "clean" ] ) && [ "$BUILD" = "true" ]; then
  echo "Error: The --build flag cannot be used with the 'stop' or 'clean' actions." >&2
  exit 1
fi

# --- Main Logic ---
cd "${COMPOSE_DIR}"

# --- Pre-flight Checks (only for 'start' action) ---
if [ "$ACTION" = "start" ]; then
  if [ ! -f ".env" ]; then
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
# Egress proxy users, one per client role (infra/egress-proxy/entrypoint.sh)
EGRESS_PROXY_PASSWORDS=(EGRESS_PROXY_LLM_PASSWORD EGRESS_PROXY_ALERTING_PASSWORD EGRESS_PROXY_TITUS_PASSWORD
  EGRESS_PROXY_JUPYTER_PASSWORD EGRESS_PROXY_SYMBOLS_PASSWORD)
# Secrets the compose files require (${NAME:?}) that nemesis-ctl generates when unset
GENERATED_SECRETS=(HASURA_ADMIN_SECRET LITELLM_SALT_KEY LITELLM_ADMIN_PASSWORD POSTGRES_PASSWORD RABBITMQ_PASSWORD
  S3_SECRET_KEY CHATBOT_DB_PASSWORD DAPR_API_TOKEN EGRESS_PROXY_LLM_PASSWORD EGRESS_PROXY_ALERTING_PASSWORD
  EGRESS_PROXY_TITUS_PASSWORD EGRESS_PROXY_JUPYTER_PASSWORD EGRESS_PROXY_SYMBOLS_PASSWORD)
if [ "$ACTION" = "start" ]; then
  # Generate random values for any that are unset (values already in .env are kept; the values listed after a
  # name are old public defaults, kept with a warning)
  ensure_random_env_secret .env HASURA_ADMIN_SECRET pass456
  ensure_random_env_secret .env POSTGRES_PASSWORD Qwerty12345
  ensure_random_env_secret .env RABBITMQ_PASSWORD Qwerty12345
  ensure_random_env_secret .env S3_SECRET_KEY Qwerty12345
  ensure_random_env_secret .env CHATBOT_DB_PASSWORD chatbot_pass_change_me
  # Authenticates the apps to their Dapr sidecars (DAPR_API_TOKEN on both)
  ensure_random_env_secret .env DAPR_API_TOKEN
  # The egress proxy's users (the clients get them in their HTTPS_PROXY URLs)
  ensure_random_env_secret .env EGRESS_PROXY_LLM_PASSWORD
  ensure_random_env_secret .env EGRESS_PROXY_ALERTING_PASSWORD
  ensure_random_env_secret .env EGRESS_PROXY_TITUS_PASSWORD
  ensure_random_env_secret .env EGRESS_PROXY_JUPYTER_PASSWORD
  ensure_random_env_secret .env EGRESS_PROXY_SYMBOLS_PASSWORD
  # The salt must be settled before the admin password: it falls back to the old default only when
  # this deployment already has data that may have been encrypted with it.
  POSTGRES_DATA_EXISTS=false
  if docker volume inspect nemesis_postgres_data > /dev/null 2>&1; then
    POSTGRES_DATA_EXISTS=true
  fi
  ensure_litellm_salt_key .env "$POSTGRES_DATA_EXISTS"
  ensure_random_env_secret .env LITELLM_ADMIN_PASSWORD admin123
  # The Nemesis login (user NEMESIS_USER, default "n"); "n" was the old public default password
  ensure_random_env_secret .env NEMESIS_PASSWORD n
  warn_if_env_file_shared .env
  export_url_encoded_credentials .env POSTGRES_USER POSTGRES_PASSWORD RABBITMQ_USER RABBITMQ_PASSWORD \
    "${EGRESS_PROXY_PASSWORDS[@]}" || exit 1
  export_nemesis_login .env || exit 1
  # A self-signed certificate per deployment (none ships with Nemesis); your own server.crt/server.key is kept
  ensure_tls_certificate infra/traefik/certs .env || exit 1
  export_tls_certificate_fingerprint infra/traefik/certs
else
  # stop/clean never generate or write secrets (a `clean` must not settle a salt for a volume it is
  # about to delete) and don't need the URL-encoded credentials, which only matter to running services.
  # `down` still interpolates the compose file, so supply throwaway values for required secrets that
  # were never generated.
  export_placeholders_for_compose_down .env "${GENERATED_SECRETS[@]}" NEMESIS_LOGIN_HTPASSWD
fi

# --- Build Command ---
declare -a DOCKER_CMD=("docker" "compose")
declare -a ENV_VARS=()

# 1. Handle Profiles and associated Environment Variables
if [ "$MONITORING" = "true" ]; then
  ENV_VARS+=("NEMESIS_MONITORING=enabled")
  DOCKER_CMD+=("--profile" "monitoring")
fi

if [ "$JUPYTER" = "true" ]; then
  DOCKER_CMD+=("--profile" "jupyter")
fi

if [ "$LLM" = "true" ]; then
  DOCKER_CMD+=("--profile" "llm")
  if [ -n "${PHOENIX_ENABLED:-}" ] && [ "$PHOENIX_ENABLED" != "true" ] && [ "$PHOENIX_ENABLED" != "false" ]; then
    echo "Error: PHOENIX_ENABLED must be 'true' or 'false', got '$PHOENIX_ENABLED'." >&2
    exit 1
  fi
  ENV_VARS+=("PHOENIX_ENABLED=${PHOENIX_ENABLED:-true}")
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

# 3. Handle Action
if [ "$ACTION" = "start" ]; then
  echo "--- Preparing to Start Services for '$ENVIRONMENT' environment ---"

  # Generate version.json for local builds
  echo "Generating version information..."
  "${SCRIPT_DIR}/generate-version.sh" "${COMPOSE_DIR}/version.json" "local"
  # Prod images bake it in at build time (dev mounts the repo-root copy)
  cp "${COMPOSE_DIR}/version.json" "${COMPOSE_DIR}/projects/frontend/public/version.json"

  if [ "$BUILD" = "true" ]; then
    # Base images must be built for both dev and prod before starting
    echo "Ensuring base images are built..."
    docker compose -f compose.base.yaml build

    echo "Building and starting services..."
    DOCKER_CMD+=("up" "--build" "-d")
  else
    echo "Starting services..."
    DOCKER_CMD+=("up" "-d")
  fi

elif [ "$ACTION" = "stop" ]; then
  echo "--- Preparing to Stop Services for '$ENVIRONMENT' environment ---"
  DOCKER_CMD+=("down")

elif [ "$ACTION" = "clean" ]; then
  echo "--- Preparing to Clean Services and Volumes for '$ENVIRONMENT' environment ---"
  # The --volumes flag removes named volumes defined in the compose file.
  DOCKER_CMD+=("down" "--volumes")
fi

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
if [ "$ACTION" = "start" ]; then
  echo "Services are up and running."
elif [ "$ACTION" = "clean" ]; then
  echo "Services, containers, and volumes have been stopped and removed."
else
  echo "Services and containers have been stopped and removed."
fi