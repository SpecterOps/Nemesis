#!/usr/bin/env bash
# Run by the postgres image when its data volume is first created (after 01-schema.sql): sets the password of
# nemesis_api, the role web-api runs a request's queries as (it sees only the caller's projects), from
# NEMESIS_API_DB_PASSWORD. The role has no default password; without NEMESIS_API_DB_PASSWORD it can't log in.
# The entrypoint may source this file, so it never calls exit.
if [ -n "${NEMESIS_API_DB_PASSWORD:-}" ]; then
  # Passed as a psql variable (not on the command line); kept out of pg_stat_statements
  psql -v ON_ERROR_STOP=1 -v api_password="$NEMESIS_API_DB_PASSWORD" --username "$POSTGRES_USER" \
    --dbname "${POSTGRES_DB:-$POSTGRES_USER}" <<'EOSQL'
SET pg_stat_statements.track_utility = off;
ALTER ROLE nemesis_api WITH PASSWORD :'api_password';
EOSQL
else
  echo "NEMESIS_API_DB_PASSWORD is not set: nemesis_api gets no password and can't log in" >&2
fi

if [ -n "${NEMESIS_ALERTING_DB_PASSWORD:-}" ]; then
  psql -v ON_ERROR_STOP=1 -v alerting_password="$NEMESIS_ALERTING_DB_PASSWORD" --username "$POSTGRES_USER" \
    --dbname "${POSTGRES_DB:-$POSTGRES_USER}" <<'EOSQL'
SET pg_stat_statements.track_utility = off;
ALTER ROLE nemesis_alerting WITH PASSWORD :'alerting_password';
EOSQL
fi
