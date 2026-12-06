#!/usr/bin/env bash
# Run against Docker with the branch's PostgreSQL image already cached.
# Each optional argument is a commit whose PostgreSQL schema should upgrade to the checkout's.
set -euo pipefail

repo=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
scratch=$(mktemp -d)
container="nemesis-upgrade-test-${scratch##*.}"
volume="$container"
container_id=
volume_id=
cleanup() {
  if [[ -n "$container_id" ]]; then docker rm -f "$container_id" >/dev/null; fi
  if [[ -n "$volume_id" ]]; then docker volume rm "$volume_id" >/dev/null; fi
  rm -rf "$scratch"
}
trap cleanup EXIT

# Docker needs to traverse the mounted fixture directory as its PostgreSQL user.
chmod 755 "$scratch"
image=$(awk '$0 == "  postgres:" { found = 1 } found && $1 == "image:" { print $2; exit }' "$repo/compose.yaml")
start() {
  local scripts=$1
  shift
  container_id=$(docker run -d --pull never --name "$container" --network none \
    -e POSTGRES_USER=qa_owner -e POSTGRES_PASSWORD=fixture_owner_password -e POSTGRES_DB=enrichment \
    -e NEMESIS_API_DB_PASSWORD=fixture_api_password \
    -v "$scripts:/docker-entrypoint-initdb.d:ro" -v "$volume_id:/var/lib/postgresql" \
    "$@" "$image" postgres -c shared_preload_libraries=pg_stat_statements)
  for ((attempt=0; attempt<45; attempt++)); do
    if docker exec "$container_id" pg_isready -q -h 127.0.0.1 -U qa_owner -d enrichment 2>/dev/null; then
      return
    fi
    sleep 1
  done
  docker logs "$container_id"
  return 1
}
sql() {
  docker exec -i "$container_id" psql -XqAt -v ON_ERROR_STOP=1 -U qa_owner -d enrichment "$@"
}

if (( $# == 0 )); then
  # The schema before project-based authorization was introduced.
  set -- e9f252e001977ad809c69677bdbba9405aa2c173
fi
for baseline; do
  git -C "$repo" show "$baseline:infra/postgres/01-schema.sql" > "$scratch/01-schema.sql"
  volume_id=$(docker volume create "$volume")
  start "$scratch"
  legacy=$(sql -c "SELECT to_regclass('projects') IS NULL")
  if [[ $legacy == f ]]; then
    sql -c "INSERT INTO projects (name) VALUES ('qa-project')"
  fi
  sql <<'SQL'
INSERT INTO files_enriched (
    object_id, agent_id, source, project, timestamp, expiration, path, file_name, size,
    magic_type, mime_type, is_plaintext, is_container, hashes
) VALUES (
    '00000000-0000-0000-0000-000000000001', 'qa', 'host://fixture', 'qa-project', now(), now(),
    '/child.txt', 'child.txt', 4, 'text', 'text/plain', true, false, '{}'
);
INSERT INTO workflows (wf_id, object_id, status)
VALUES ('qa-workflow', '00000000-0000-0000-0000-000000000001', 'COMPLETED');
SQL
  if [[ $legacy == t ]]; then
    sql <<'SQL'
INSERT INTO file_listings (source, path, status, object_id, updated_at) VALUES
    ('host://fixture', '/child.txt', 'collected', '00000000-0000-0000-0000-000000000001', '2026-01-01T00:00:00Z'),
    ('host://fixture', '/unknown.txt', 'needs_to_be_collected', NULL, '2026-01-01T00:00:00Z');
INSERT INTO file_linkings (source, file_path_1, file_path_2)
VALUES ('host://fixture', '/child.txt', '/unknown.txt');
SQL
  fi
  docker rm -f "$container_id" >/dev/null
  container_id=
  start "$repo/infra/postgres" --entrypoint /docker-entrypoint-initdb.d/startup/entrypoint.sh
  [[ $(sql -c "SELECT to_regclass('auth.roles') IS NOT NULL") == t ]]
  [[ $(sql -c 'SELECT count(*) FROM auth.schema_migrations WHERE version = 1') == 1 ]]
  [[ $(sql -c "SELECT project FROM files_enriched WHERE file_name = 'child.txt'") == qa-project ]]
  [[ $(sql -c "SELECT pg_get_expr(polqual, polrelid) LIKE '%files_enriched%' FROM pg_policy
    WHERE polrelid = 'workflows'::regclass AND polname = 'project_access'") == t ]]
  if [[ $legacy == t ]]; then
    [[ $(sql -c "SELECT project FROM file_listings WHERE path = '/child.txt'") == qa-project ]]
    [[ $(sql -c "SELECT count(*) FROM file_listings WHERE updated_at = '2026-01-01T00:00:00Z'") == 2 ]]
    [[ $(sql -c "SELECT p.archived FROM file_listings l JOIN projects p ON p.name = l.project
      WHERE l.path = '/unknown.txt'") == t ]]
    [[ $(sql -c "SELECT p.archived FROM file_linkings l JOIN projects p ON p.name = l.project") == t ]]
  fi

  # Updating the login role must work on an existing volume. A further restart keeps accounts and
  # preserves an intentionally deleted default project.
  docker exec -e PGPASSWORD=fixture_api_password "$container_id" \
    psql -XqAt -h 127.0.0.1 -v ON_ERROR_STOP=1 -U nemesis_api -d enrichment -c 'SELECT 1' >/dev/null
  sql -c "DELETE FROM projects WHERE name = 'default'"
  docker rm -f "$container_id" >/dev/null
  container_id=
  start "$repo/infra/postgres" --entrypoint /docker-entrypoint-initdb.d/startup/entrypoint.sh
  [[ $(sql -c "SELECT count(*) FROM projects WHERE name = 'default'") == 0 ]]
  [[ $(sql -c "SELECT count(*) FROM workflows WHERE wf_id = 'qa-workflow'") == 1 ]]
  docker rm -f "$container_id" >/dev/null
  container_id=
  docker volume rm "$volume_id" >/dev/null
  volume_id=
  printf 'PostgreSQL upgrade from %s passed\n' "$baseline"
done
