#!/usr/bin/env bash
# Run by the postgres image when its data volume is first created (after 01-schema.sql): sets the passwords of the
# limited roles, which have no default password (without one a role can't log in):
#   nemesis_api        from NEMESIS_API_DB_PASSWORD: the role web-api runs a request's queries as (it sees only the
#                      caller's projects)
#   nemesis_alerting   from NEMESIS_ALERTING_DB_PASSWORD: the alerting service's role (only the alerting schema's
#                      functions)
#   nemesis_agents     from NEMESIS_AGENTS_DB_PASSWORD: the agents service's role (the agents' tables, reads, and two
#                      functions; it writes other data only through web-api's MCP tools)
# The entrypoint may source this file, so it never calls exit.
set_role_password() {
  # Passed as a psql variable (not on the command line); kept out of pg_stat_statements
  psql -v ON_ERROR_STOP=1 -v role="$1" -v password="$2" --username "$POSTGRES_USER" \
    --dbname "${POSTGRES_DB:-$POSTGRES_USER}" <<'EOSQL'
SET pg_stat_statements.track_utility = off;
ALTER ROLE :"role" WITH PASSWORD :'password';
EOSQL
}

if [ -n "${NEMESIS_API_DB_PASSWORD:-}" ]; then
  set_role_password nemesis_api "$NEMESIS_API_DB_PASSWORD"
else
  echo "NEMESIS_API_DB_PASSWORD is not set: nemesis_api gets no password and can't log in" >&2
fi

if [ -n "${NEMESIS_ALERTING_DB_PASSWORD:-}" ]; then
  set_role_password nemesis_alerting "$NEMESIS_ALERTING_DB_PASSWORD"
else
  echo "NEMESIS_ALERTING_DB_PASSWORD is not set: nemesis_alerting gets no password and can't log in" >&2
fi

if [ -n "${NEMESIS_AGENTS_DB_PASSWORD:-}" ]; then
  set_role_password nemesis_agents "$NEMESIS_AGENTS_DB_PASSWORD"
else
  echo "NEMESIS_AGENTS_DB_PASSWORD is not set: nemesis_agents gets no password and can't log in" >&2
fi
