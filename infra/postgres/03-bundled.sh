#!/usr/bin/env bash
# Run by the postgres image when its data volume is first created, after 01-schema.sql and 02-seed.sql and before
# 04-api-password.sh. What only the bundled server has (on Amazon RDS common.db_bootstrap makes the databases, and
# there is no PgBouncer or postgres-exporter):
#   - the databases of LiteLLM and Phoenix, each owned by its own role (they create their tables at startup), which
#     nobody else may connect to but nemesis_agents, to call the one function each has for it
#     (litellm-database.sql.in, phoenix-database.sql.in);
#   - nemesis_exporter, postgres-exporter's role: pg_monitor, and CONNECT on the application database;
#   - nemesis_pgbouncer, PgBouncer's auth_user: it may only call pgbouncer.user_lookup (its auth_query), which gives
#     the password hash of a login role that is not a superuser.
# docs/database_roles.md has the reasons. The entrypoint may source this file, so it never calls exit.

bundled_psql() {
  psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --no-password "$@"
}

for db in litellm phoenix; do
  bundled_psql --dbname "${POSTGRES_DB:-$POSTGRES_USER}" -v db="$db" -v owner="nemesis_$db" <<'EOSQL'
CREATE DATABASE :"db" OWNER :"owner";
REVOKE ALL ON DATABASE :"db" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"db" TO nemesis_agents;
EOSQL
  # In the new database: its public schema closed to others, and the one function nemesis_agents may call there
  bundled_psql --dbname "$db" --file "$(dirname "${BASH_SOURCE[0]}")/$db-database.sql.in"
done

bundled_psql --dbname "${POSTGRES_DB:-$POSTGRES_USER}" <<'EOSQL'
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'nemesis_exporter') THEN
        CREATE USER nemesis_exporter;
    END IF;
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'nemesis_pgbouncer') THEN
        CREATE USER nemesis_pgbouncer;
    END IF;
END
$$;
GRANT pg_monitor TO nemesis_exporter;
-- The maintenance databases are the bootstrap superuser's alone
REVOKE ALL ON DATABASE postgres, template1 FROM PUBLIC;
GRANT CONNECT ON DATABASE enrichment TO nemesis_exporter, nemesis_pgbouncer;

-- PgBouncer's auth_query, SELECT * FROM pgbouncer.user_lookup($1): the name and password hash (SCRAM secret) of
-- login role I_USERNAME (NULL once its VALID UNTIL has passed); no row for a superuser, a role that can't log in, or
-- PgBouncer's own. PgBouncer runs it in enrichment (its auth_dbname) whichever database a client asks for, litellm
-- included. SECURITY DEFINER and owned by the bootstrap superuser: pg_shadow is readable by superusers only.
CREATE SCHEMA IF NOT EXISTS pgbouncer;
REVOKE ALL ON SCHEMA pgbouncer FROM PUBLIC;
GRANT USAGE ON SCHEMA pgbouncer TO nemesis_pgbouncer;
CREATE OR REPLACE FUNCTION pgbouncer.user_lookup(i_username text, OUT usename name, OUT passwd text)
RETURNS SETOF record
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT s.usename, CASE WHEN s.valuntil < now() THEN NULL ELSE s.passwd END FROM pg_catalog.pg_shadow s
    WHERE s.usename = i_username AND NOT s.usesuper AND s.usename <> 'nemesis_pgbouncer'
$$;
REVOKE ALL ON FUNCTION pgbouncer.user_lookup(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION pgbouncer.user_lookup(text) TO nemesis_pgbouncer;
EOSQL
