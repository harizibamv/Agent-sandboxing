#!/bin/bash
# Runs a command on a copy of apps/backend in a Linux container: in-container.sh IMAGE COMMAND...
# SANDBOX_CACHE_DIR puts the build files into a host folder instead of a Docker volume, for when Docker's disk is short of space.
# It copies instead of mounting, so it is fast on Windows and never writes to the working tree.
set -euo pipefail
export MSYS_NO_PATHCONV=1
image=$1; shift
cache=${SANDBOX_CACHE_DIR:-agent-sandboxing-gobuild}
cd "$(dirname "$0")/../apps/backend"
tar cf - --exclude=./tmp . | docker run --rm -i --memory "${SANDBOX_CHECK_MEMORY:-4g}" -v agent-sandboxing-gomod:/go/pkg/mod -v "$cache:/root/.cache" -e GOFLAGS="${GOFLAGS:--buildvcs=false}" -e GOTMPDIR=/root/.cache/tmp \
  "$image" bash -c 'mkdir -p /src /root/.cache/tmp && cd /src && tar xf - && "$@"' _ "$@"
