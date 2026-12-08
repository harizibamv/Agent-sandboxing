#!/bin/bash
# Runs a command on a copy of apps/backend in a Linux container: in-container.sh IMAGE COMMAND...
# It copies instead of mounting, so it is fast on Windows and never writes to the working tree.
set -euo pipefail
export MSYS_NO_PATHCONV=1
image=$1; shift
cd "$(dirname "$0")/../apps/backend"
tar cf - --exclude=./tmp . | docker run --rm -i --memory 4g -v agent-sandboxing-gomod:/go/pkg/mod -v agent-sandboxing-gobuild:/root/.cache -e GOFLAGS=-buildvcs=false \
  "$image" bash -c 'mkdir /src && cd /src && tar xf - && "$@"' _ "$@"
