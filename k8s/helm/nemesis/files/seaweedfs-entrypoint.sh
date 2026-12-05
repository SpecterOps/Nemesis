#!/bin/sh
# The bundled object store's S3 identities (s3.json), then SeaweedFS. Helm serves a copy
# (k8s/helm/nemesis/files/seaweedfs-entrypoint.sh): change both.
#
# "admin" (S3_ACCESS_KEY / S3_SECRET_KEY) may do anything; only the bucket-creating init job uses it. Each service has
# its own identity with only the actions it needs on the bucket (S3_BUCKET): access key "<S3_ACCESS_KEY>-<service>",
# secret key the SHA-256 (hex) of "<service>:<S3_SECRET_KEY>", which the start scripts and Helm derive the same way
# for that service alone. A service's key never gives another service's access or the admin's.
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
  identity admin "$S3_ACCESS_KEY" "$S3_SECRET_KEY" Admin Read List Tagging Write
  printf ',\n'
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
  printf '\n]}\n'
} > /etc/seaweedfs/s3.json

exec weed "$@"
