| Quantity | Result |
|---|---|
| Runs in the benchmark below | {{TOTAL}}, of which {{FAILED}} failed |
| Agents at the same time | 200 |
| Best rate | {{BEST}} finished runs per second, with 16 slots and a command that does nothing |
| Warm start, one at a time | p50 44 ms, p95 105 ms, p99 162 ms |
| Cold start, one at a time | p50 279 ms, p95 556 ms, p99 960 ms |
| Idle sandboxes at the same time | 192 in 2.5 GiB of memory |
| Memory of one idle sandbox | about 12.5 MiB |
| Steady load | 1 run per second for 10 minutes: 600 of 600 succeeded |
| Cleanup | 0.2 s on average, at most 2.5 s; nothing left behind |

The best rate must not be compared directly with the target of 1.67 starts per second. A real test suite runs for minutes and keeps its slot for all that time.
