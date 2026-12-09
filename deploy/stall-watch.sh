#!/bin/sh
# Prints every moment when this Linux system stood still for more than a second. It shares nothing with the stack, so a
# line here means that the machine stopped, not the service. deploy/load.sh runs it next to the ladder.
up() { cut -d' ' -f1 /proc/uptime; }
a=$(date +%s.%N); u=$(up)
while :; do
  sleep 0.2; b=$(date +%s.%N); v=$(up)
  awk -v a="$a" -v b="$b" -v u="$u" -v v="$v" 'BEGIN { if (b-a > 1) printf "%s stood still for %.1f s (kernel clock counted %.1f s)\n", strftime("%H:%M:%S", b, 1), b-a, v-u; fflush() }'
  a=$b; u=$v
done
