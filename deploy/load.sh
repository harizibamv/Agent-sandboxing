#!/bin/bash
# Load tests. Usage: load.sh start | hold [counts] | rate [duration] | all. Results go to tmp/load-*.log.
# It changes the settings of this project's host container and puts them back at the end.
set -euo pipefail
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1
mkdir -p tmp
ext=""; [ "${OS:-}" = Windows_NT ] && ext=.exe
(cd apps/backend && go build -o "../../tmp/loadgen$ext" ./cmd/loadgen)
gen="tmp/loadgen$ext"
trap 'docker compose up -d --wait host >/dev/null 2>&1' EXIT

host() { env "$@" docker compose up -d --wait host >/dev/null 2>&1; }
left() { # prints what exists besides the warm pool
  sleep 8
  docker exec agent-sandboxing-host-1 sh -c 'echo "on the host: $(ls /run/sandbox/s | wc -l) state, $(ls -d /sys/fs/cgroup/sandboxes/*-* 2>/dev/null | wc -l) cgroups, $(ls /sys/class/net | grep -c ^vh) links"' || true
  docker exec agent-sandboxing-postgres-1 psql -U sandbox_owner sandbox -Atc "SELECT 'in the database: '||(SELECT count(*) FROM sandboxes WHERE state<>'destroyed')||' live sandboxes, '||(SELECT count(*) FROM quota_reservations q WHERE released_at IS NULL)||' open reservations'"
  docker exec agent-sandboxing-host-1 sandbox health http://127.0.0.1:9092/metrics && docker compose logs --since "$1" host | grep -c 'orphan removed' | sed 's/^/orphans removed by the reaper: /' || true
}

start() {
  for d in gvisor runc-dev; do
    echo "== $d, cold, one at a time"; host SANDBOX_DRIVER=$d SANDBOX_WARM_POOL=0; $gen start -n 60 -c 1
    echo "== $d, warm, one at a time"; host SANDBOX_DRIVER=$d SANDBOX_WARM_POOL=4; sleep 3; $gen start -n 60 -c 1 -gap 400ms
  done
}
hold() {
  for n in ${*:-32 96 160 192 224}; do
    host SANDBOX_SLOTS=$n SANDBOX_WARM_POOL=0
    echo "== $n sandboxes of 1 vCPU and 256 MiB"
    $gen hold -n $n -seconds 45 & p=$!
    sleep 40; docker stats --no-stream --format 'host container: {{.MemUsage}} CPU {{.CPUPerc}}' agent-sandboxing-host-1; wait $p || true
  done
}
rate() {
  host SANDBOX_SLOTS=4 SANDBOX_WARM_POOL=2
  echo "== 1 run per second for ${1:-10m}, 4 slots, pool of 2"
  $gen rate -rate 1 -for "${1:-10m}"
  left "${1:-10m}"
}
case "${1:-all}" in
  start) start 2>&1 | tee tmp/load-start.log ;;
  hold) hold "${@:2}" 2>&1 | tee tmp/load-hold.log ;;
  rate) rate "${2:-10m}" 2>&1 | tee tmp/load-rate.log ;;
  all) "$0" start; "$0" hold; "$0" rate ;;
  *) echo "usage: load.sh start|hold|rate|all" >&2; exit 2 ;;
esac
