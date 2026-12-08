#!/bin/bash
# Needs: docker build -t agent-sandboxing-host-base:dev -f deploy/Dockerfile --target host-base .
# Runs the privileged host tests, one container per driver at the same time. Usage: test-host.sh [go test -run pattern]
set -euo pipefail
cd "$(dirname "$0")/../apps/backend"
export GOOS=linux CGO_ENABLED=0 MSYS_NO_PATHCONV=1
out=../../tmp; mkdir -p "$out"
go build -trimpath -ldflags='-s -w' -o "$out/sandbox-guest" ./cmd/sandbox-guest &
go build -trimpath -ldflags='-s -w' -o "$out/sandbox-probe" ./cmd/sandbox-probe &
go test -c -tags sandboxhost -o "$out/hostops.test" ./internal/hostops &
wait %1 && wait %2 && wait %3
chmod +x "$out"/sandbox-* "$out/hostops.test"
rc=0; pids=()
for d in gvisor runc-dev; do
  (
    n="agent-sandboxing-hosttest-$d"; docker rm -f "$n" >/dev/null 2>&1 || true
    docker create --name "$n" --init --privileged --cgroupns=private --memory 2560m --tmpfs /run:exec -e TEST_DRIVER=$d agent-sandboxing-host-base:dev \
      /usr/local/bin/hostops.test -test.v -test.parallel 4 -test.timeout 100s -test.run "${1:-.}" >/dev/null
    docker cp -q "$out/hostops.test" "$n:/usr/local/bin/hostops.test"; docker cp -q "$out/sandbox-probe" "$n:/usr/local/bin/sandbox-probe"
    docker cp -q "$out/sandbox-guest" "$n:/opt/sandbox/rootfs/node/sbin/sandbox-guest"
    r=0; timeout 110 docker start -a "$n" > "$out/hosttest-$d.log" 2>&1 || r=$?
    docker rm -f "$n" >/dev/null; exit $r
  ) & pids+=($!)
done
for p in "${pids[@]}"; do wait "$p" || rc=1; done
grep -hE '^\s*--- (PASS|FAIL)|^(PASS|FAIL|panic|setup)' "$out"/hosttest-*.log || true
exit $rc
