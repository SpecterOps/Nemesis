#!/usr/bin/env bash
set -euo pipefail
#
# Checks that the Tika release document-conversion pins (TIKA_VERSION in its Dockerfile) is still on the Apache CDN.
# The CDN carries only current releases: once Apache drops the pinned one, builds fall back to archive.apache.org,
# which is slow and often unreachable. Exits non-zero when the pin is gone from the CDN, so it gets bumped (with its
# TIKA_SHA512) before builds start failing. Also says when a newer release is out. Needs curl.
#

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DOCKERFILE="$(dirname "$SCRIPT_DIR")/projects/document_conversion/Dockerfile"
CDN="https://dlcdn.apache.org/tika"

VERSION="$(sed -nE 's/^ARG TIKA_VERSION="([^"]+)".*/\1/p' "$DOCKERFILE" | head -n1)"
if [[ -z "$VERSION" ]]; then
    echo "ERROR: no ARG TIKA_VERSION=\"...\" in $DOCKERFILE" >&2
    exit 2
fi

URL="${CDN}/${VERSION}/tika-app-${VERSION}.zip"
if ! curl -fsSI --retry 2 -m 30 -o /dev/null "$URL"; then
    echo "ERROR: Tika ${VERSION} is no longer on the Apache CDN (${URL})." >&2
    echo "Bump TIKA_VERSION and TIKA_SHA512 in projects/document_conversion/Dockerfile to a current release" >&2
    echo "(${CDN}/), checking the .sha512 signature against https://downloads.apache.org/tika/KEYS." >&2
    exit 1
fi
echo "OK: Tika ${VERSION} is on the Apache CDN."

# Newest release the CDN lists (directories named like 4.2.0); for information only
LATEST="$(curl -fsS -m 30 "${CDN}/" | grep -oE 'href="[0-9]+(\.[0-9]+)+/"' | grep -oE '[0-9]+(\.[0-9]+)+' | sort -V | tail -n1 || true)"
if [[ -n "$LATEST" && "$LATEST" != "$VERSION" ]] && [[ "$(printf '%s\n%s\n' "$VERSION" "$LATEST" | sort -V | tail -n1)" == "$LATEST" ]]; then
    echo "Note: Tika ${LATEST} is out; ${VERSION} leaves the CDN once Apache drops it."
fi
