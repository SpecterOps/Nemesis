#!/usr/bin/env bash
# Run by the postgres image when its data volume is first created (after the .sql files and 03-bundled.sh): sets the
# passwords of the login roles, which have no default password (without one a role can't log in). Each comes from
# NEMESIS_<NAME>_DB_PASSWORD, NAME the role's name after "nemesis_" in capitals:
#   nemesis_web           web-api, outside a request (sign-in, accounts, MCP actions, the agent runs it checks)
#   nemesis_api           web-api, a request's queries (it sees only the caller's projects)
#   nemesis_enrichment    file-enrichment
#   nemesis_conversion    document-conversion
#   nemesis_decompiler    decompiler-service
#   nemesis_housekeeping  housekeeping (deletes expired and expunged data)
#   nemesis_agents        the agents service (the agents' tables and chats; one function each in the litellm and
#                         phoenix databases; it writes other data only through web-api's MCP tools)
#   nemesis_alerting      alerting (only the alerting schema's functions)
#   nemesis_hasura        Hasura (owns hdb_catalog; reads and writes the tables it serves)
#   nemesis_litellm       LiteLLM (owns the litellm database)
#   nemesis_phoenix       Phoenix (owns the phoenix database)
#   nemesis_dapr          the Dapr sidecars' state store (owns the dapr schema)
#   nemesis_exporter      postgres-exporter (pg_monitor)
#   nemesis_pgbouncer     PgBouncer's auth_user (only pgbouncer.user_lookup)
# docs/database_roles.md says what each may do. The entrypoint may source this file, so it never calls exit.
set_role_password() {
  # Passed as a psql variable (not on the command line); kept out of pg_stat_statements
  psql -v ON_ERROR_STOP=1 -v role="$1" -v password="$2" --username "$POSTGRES_USER" \
    --dbname "${POSTGRES_DB:-$POSTGRES_USER}" <<'EOSQL'
SET pg_stat_statements.track_utility = off;
ALTER ROLE :"role" WITH PASSWORD :'password';
EOSQL
}

for name in WEB API ENRICHMENT CONVERSION DECOMPILER HOUSEKEEPING AGENTS ALERTING HASURA LITELLM PHOENIX DAPR \
  EXPORTER PGBOUNCER; do
  role="nemesis_${name,,}"
  variable="NEMESIS_${name}_DB_PASSWORD"
  if [ -n "${!variable:-}" ]; then
    set_role_password "$role" "${!variable}"
  else
    echo "$variable is not set: $role gets no password and can't log in" >&2
  fi
done
unset name role variable
