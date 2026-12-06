#!/usr/bin/env bash
set -Eeuo pipefail

# Keep the image's initialization and privilege handling. For an existing cluster run the
# versioned schema with the image's socket-only server before opening PostgreSQL to clients.
upstream=/usr/local/bin/docker-entrypoint.sh
source "$upstream"
if [[ ${1:-} == -* ]]; then
  set -- postgres "$@"
fi
if [[ ${1:-} != postgres || ! -s "$PGDATA/PG_VERSION" ]] || _pg_want_help "$@"; then
  exec "$upstream" "$@"
fi

docker_setup_env
docker_create_db_directories
if [[ $(id -u) == 0 ]]; then
  exec gosu postgres bash "$0" "$@"
fi

export PGPASSWORD="${PGPASSWORD:-$POSTGRES_PASSWORD}"
unset PGHOST PGHOSTADDR
docker_temp_server_start "$@"
trap docker_temp_server_stop EXIT
trap 'exit 143' TERM
trap 'exit 130' INT
docker_process_init_files /docker-entrypoint-initdb.d/{01-schema.sql,03-chatbot-password.sh,04-api-password.sh}
docker_temp_server_stop
trap - EXIT TERM INT
unset PGPASSWORD
exec "$upstream" "$@"
