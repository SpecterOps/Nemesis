#!/usr/bin/env bash
# Run by the postgres image when its data volume is first created (after 01-schema.sql): sets the password of
# chatbot_readonly, the chatbot's read-only role, from CHATBOT_DB_PASSWORD. The role has no default password;
# without CHATBOT_DB_PASSWORD it can't log in. The entrypoint may source this file, so it never calls exit.
if [ -n "${CHATBOT_DB_PASSWORD:-}" ]; then
  # Passed as a psql variable (not on the command line); kept out of pg_stat_statements
  psql -v ON_ERROR_STOP=1 -v chatbot_password="$CHATBOT_DB_PASSWORD" --username "$POSTGRES_USER" \
    --dbname "${POSTGRES_DB:-$POSTGRES_USER}" <<'EOSQL'
SET pg_stat_statements.track_utility = off;
ALTER ROLE chatbot_readonly WITH PASSWORD :'chatbot_password';
EOSQL
else
  echo "CHATBOT_DB_PASSWORD is not set: chatbot_readonly gets no password and can't log in" >&2
fi
