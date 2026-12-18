#!/bin/sh
# The bundled object store's S3 identities (s3.json), then SeaweedFS, which creates the bucket (S3_BUCKET) once it
# answers. Helm serves a copy (k8s/helm/nemesis/files/seaweedfs-entrypoint.sh): change both.
#
# Each service has its own identity with only the actions it needs on the bucket: access key
# "<S3_ACCESS_KEY>-<service>", secret key the SHA-256 (hex) of "<service>:<S3_SECRET_KEY>", which the start scripts
# and Helm derive the same way for that service alone. A service's key never gives another service's access, and no
# identity may do more (the bucket is created through the master on loopback, not S3).
set -eu

: "${S3_ACCESS_KEY:?}" "${S3_SECRET_KEY:?}" "${S3_BUCKET:?}"

# A JSON string's characters: escape backslashes and quotes (the keys are random alphanumerics; this keeps any
# other value from breaking the file)
json() { printf '%s' "$1" | sed 's/[\\"]/\\&/g'; }

# identity NAME ACCESS_KEY SECRET_KEY ACTION...
identity() {
  name=$1 access=$2 secret=$3
  shift 3
  actions=""
  for action in "$@"; do actions="${actions:+$actions, }\"$action\""; done
  printf '    {"name": "%s", "credentials": [{"accessKey": "%s", "secretKey": "%s"}], "actions": [%s]}' \
    "$name" "$(json "$access")" "$(json "$secret")" "$actions"
}

# service NAME ACTION...: the service's identity, its actions limited to the bucket
service() {
  name=$1
  shift
  scoped=""
  for action in "$@"; do scoped="$scoped $action:$S3_BUCKET"; done
  # shellcheck disable=SC2086  # one argument per action
  identity "$name" "$S3_ACCESS_KEY-$name" "$(printf '%s:%s' "$name" "$S3_SECRET_KEY" | sha256sum | cut -d' ' -f1)" \
    $scoped
}

umask 077
{
  echo '{"identities": ['
  service web-api Read Write List # uploads, downloads, deletes; "delete all files" lists the bucket
  printf ',\n'
  service file-enrichment Read Write
  printf ',\n'
  service document-conversion Read Write
  printf ',\n'
  service agents Read Write
  printf ',\n'
  service decompiler Read Write
  printf ',\n'
  service dotnet Read Write
  printf ',\n'
  service titus Read
  printf ',\n'
  service housekeeping List Write # lists and deletes expired files, never reads them
  printf ',\n'
  # Reads the archives it parses and writes the members it extracts, never lists; SeaweedFS has no action that writes
  # without deleting (Write covers both)
  service archive-worker Read Write
  printf '\n]}\n'
} > /etc/seaweedfs/s3.json

# The bucket, through the shell on loopback (the master has no network listener); the health checks wait for
# /tmp/bucket-ready. A bucket that exists already is kept.
weed_shell() { printf '%s\n' "$1" | timeout 30 weed shell -master=127.0.0.1:9333 2>/dev/null; }
rm -f /tmp/bucket-ready
(
  until weed_shell s3.bucket.list | awk -v bucket="$S3_BUCKET" '$1 == bucket { found = 1 } END { exit !found }'; do
    weed_shell "s3.bucket.create -name $S3_BUCKET" >/dev/null || true
    sleep "${SEAWEEDFS_BUCKET_RETRY_INTERVAL:-2}"
  done
  touch /tmp/bucket-ready
  echo "Bucket $S3_BUCKET is ready"
) &

exec weed "$@"
