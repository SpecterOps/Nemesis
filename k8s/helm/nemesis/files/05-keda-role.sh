#!/usr/bin/env bash
# Helm only (templates/configmap-postgres-init.yaml), run by the postgres image when its data volume is first created
# (after 01-schema.sql): nemesis_keda, the role KEDA logs in as to scale archive-worker
# (templates/keda/scaledobject-archive-worker.yaml). It may connect and execute public.archive_worker_demand(), which the
# schema defines; nothing else (no table, no other function it isn't granted through PUBLIC). Its password comes from
# NEMESIS_KEDA_DB_PASSWORD. The entrypoint may source this file, so it never calls exit.
if [ -n "${NEMESIS_KEDA_DB_PASSWORD:-}" ]; then
  # The password is passed as a psql variable (not on the command line) and kept out of pg_stat_statements
  psql -v ON_ERROR_STOP=1 -v password="$NEMESIS_KEDA_DB_PASSWORD" --username "$POSTGRES_USER" \
    --dbname "${POSTGRES_DB:-$POSTGRES_USER}" <<'EOSQL'
SET pg_stat_statements.track_utility = off;
CREATE ROLE nemesis_keda LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION CONNECTION LIMIT 4
    PASSWORD :'password';
SELECT format('GRANT CONNECT ON DATABASE %I TO nemesis_keda', current_database()) \gexec
GRANT USAGE ON SCHEMA public TO nemesis_keda;
GRANT EXECUTE ON FUNCTION public.archive_worker_demand() TO nemesis_keda;
EOSQL
else
  echo "NEMESIS_KEDA_DB_PASSWORD is not set: no nemesis_keda role, so KEDA can't scale archive-worker" >&2
fi
