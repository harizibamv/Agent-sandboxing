### What the numbers show

1. **Both changes help, and together they help most.** With 50 agents, P4 finishes 2.4 times as many runs as P1, and a typical result arrives in 2.3 s instead of 5.7 s.
2. **Four times the slots do not give four times the speed.** From 25 agents on, P4 stays between 16 and 21 runs per second. Sandboxes start more slowly when 16 of them start together: 298 to 387 ms at p50, against 155 to 268 ms with 4 slots. The machine is probably the limit then, but its CPU use was not recorded, so this is not proven.
3. **The warm pool helps until the queue gets long.** With 4 slots and 25 agents it raises the rate from 9.3 to 13.0 runs per second. With 16 slots and 200 agents it no longer helps (16.7 without, 16.4 with it), because new sandboxes cannot be prepared as fast as they are used. Only 23% of the starts were warm then, against 42% with 5 agents.
4. **Too much load makes runs wait, not fail.** With 200 agents the wait grows to about 11 s in P4 and 21 s or more in P1, but every run finishes. The queue and the quota do their job.
5. **The machine itself varies.** The same setup P1 gave 6.1 and 8.1 runs per second with 50 agents. Differences below about a third should not be trusted. P3 with 50 agents is out of line with its neighbours and was probably such a moment.

### How the setup evolved

| Step | Change | Effect with 25 agents |
|---|---|---|
| P1 | 4 slots, every start cold | 9.3 runs per second, typical result after 2.4 s |
| P1 to P2 | 4 sandboxes prepared in advance | 13.0 runs per second, 1.7 s |
| P1 to P3 | 16 slots instead of 4 | 13.9 runs per second, 1.5 s |
| P1 to P4 | Both | **20.6 runs per second, 1.0 s** |

P1 is again the better of its two runs. **Next step for more speed:** record the CPU use during the test, to prove what limits P4, before changing anything else.
