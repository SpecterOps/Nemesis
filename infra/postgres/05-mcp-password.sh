#!/usr/bin/env bash
# Run by the postgres image when its data volume is first created (after 01-schema.sql): sets the password of
# mcp_readonly, the read-only role of the MCP server's SQL tool, from MCP_DB_PASSWORD. The role has no default
# password; without MCP_DB_PASSWORD it can't log in. The entrypoint may source this file, so it never calls exit.
if [ -n "${MCP_DB_PASSWORD:-}" ]; then
  # Passed as a psql variable (not on the command line); kept out of pg_stat_statements
  psql -v ON_ERROR_STOP=1 -v mcp_password="$MCP_DB_PASSWORD" --username "$POSTGRES_USER" \
    --dbname "${POSTGRES_DB:-$POSTGRES_USER}" <<'EOSQL'
SET pg_stat_statements.track_utility = off;
ALTER ROLE mcp_readonly WITH PASSWORD :'mcp_password';
EOSQL
else
  echo "MCP_DB_PASSWORD is not set: mcp_readonly gets no password and can't log in" >&2
fi
