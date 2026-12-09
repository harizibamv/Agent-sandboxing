# Measured results

All numbers were measured on 2026-12-29 on one laptop: Windows 11, 16 logical CPUs, 16 GB RAM, Docker Desktop 26.1.1 on WSL2 with
7.4 GB for all containers. The host container had 2.5 GiB. **Other projects' containers and a local Kubernetes ran at the same time**, so the
numbers are for this machine under some other load. They are not a capacity promise.

Repeat them with `bash deploy/load.sh`.

## Start time

From the moment `hostd` claims a run until the guest agent has started the first command, by the host's clock. 60 runs per row, one
at a time, 1 vCPU and 256 MiB, no failures. With 60 samples, p99 is simply the slowest run.

| Driver | Mode | p50 | p95 | p99 (= max) |
|---|---|---|---|---|
| gVisor | cold | 279 ms | 556 ms | 960 ms |
| gVisor | warm | **44 ms** | 105 ms | 162 ms |
| runc-dev | cold | 123 ms | 198 ms | 407 ms |
| runc-dev | warm | 54 ms | 154 ms | 190 ms |

A warm start leaves mostly the database writes and the input, so the driver hardly matters there. From the API request to the finished run,
gVisor took 621 ms cold and 316 ms warm (p50), including up to 100 ms each for the outbox relay, the queue poll and the client's polling.

An earlier attempt is not included: the laptop went to sleep in the middle of it, and the tokens expired.

## Sandboxes at the same time

gVisor, 1 vCPU and 256 MiB limit each, all running `sleep`. They hold little memory. Sandboxes that do real work need more, so this is an upper bound.

| Requested | Running at once | Host container memory | Result |
|---|---|---|---|
| 32 | 32 | 428 MiB | all succeeded |
| 96 | 96 | 1.20 GiB | all succeeded |
| 160 | 160 | 1.96 GiB | all succeeded |
| **192** | **192** | 2.33 GiB | all succeeded |
| 224 | not measured | 2.49 of 2.5 GiB | not finished within 3 minutes: the container was at its memory limit |

That is about 12.5 MiB of real memory per idle sandbox.

The first try of this test found a bug: 1 of 160 runs failed because a helper process was killed when an unrelated thread of `hostd`
ended. It is fixed and has a regression test (`TestUnpackSurvivesParallelCreation`). The table shows the runs after the fix.

## Steady rate for 10 minutes

One new run per second for 10 minutes, gVisor, 4 slots, a pool of 2 warm sandboxes.

| | Result |
|---|---|
| Runs | 600 of 600 succeeded, 1.00 per second |
| Warm starts | 600 of 600; p50 37 ms, p95 180 ms, p99 373 ms, max 460 ms |
| Request to end | p50 311 ms, p95 618 ms, p99 885 ms, max 1,222 ms |
| Teardown | all within 2.5 s, mean 0.2 s |
| Left on the host afterwards | 2 state folders, 2 cgroups, 2 network links, 2 gVisor containers: exactly the 2 warm sandboxes |
| Left in the database | 2 live sandboxes (the pool), 0 open quota reservations |
| Orphans the reaper had to remove | **0** |

One per second is the rate that was tested, not the highest possible rate.

This is the second attempt. The first was stopped after a few minutes, because Windows ran out of memory and ended the load generator.
The load generator therefore ran in a small container this time, on the same network as the API, and not on Windows like in the
other tests. In the first attempt 43 runs ended as `host_lost`. They were left over from the test with 224 sandboxes, and the
host container was restarted under them. They were recorded as our error, and their quota came back.

## Four setups under the same load

`bash deploy/load.sh ladder PHASE SLOTS POOL` runs 5, 10, 25, 50, 100 and 200 agents, 20 seconds each. The tables and findings are in the
[README](../README.md#performance-benchmarks--results), and the raw files in [benchmark/results](../benchmark/results). Queue wait, start and
total time come from the server's own records. The rate includes the time to finish waiting runs.

While this test was being built, two trial runs lost about 43 seconds. In one of them, the containers of all projects on the machine were
almost silent for the same 42 seconds, so the whole Linux system had probably stopped. Those trials are not included. Since then
`deploy/stall-watch.sh`, a clock that shares nothing with the service, runs next to every measurement. It reported no stop in any of the five rounds.

## Failure tests

One command: `go -C tools tool task test:failure`. All passed on the final build.

End-to-end, on the live stack:

```
--- PASS: TestR6_KillEachProcessAtEachStage (152.27s)
  - PASS: TestR6_KillEachProcessAtEachStage/hostd_while_starting (12.49s)
  - PASS: TestR6_KillEachProcessAtEachStage/hostd_during_install (12.27s)
  - PASS: TestR6_KillEachProcessAtEachStage/hostd_during_test (9.08s)
  - PASS: TestR6_KillEachProcessAtEachStage/hostd_while_finalizing (29.33s)
  - PASS: TestR6_KillEachProcessAtEachStage/proxy_during_install (8.81s)
  - PASS: TestR6_KillEachProcessAtEachStage/proxy_during_test (12.55s)
  - PASS: TestR6_KillEachProcessAtEachStage/reaper_during_test (11.13s)
  - PASS: TestR6_KillEachProcessAtEachStage/hostd,_proxy_and_reaper (5.91s)
  - PASS: TestR6_KillEachProcessAtEachStage/api_and_worker_during_test (13.05s)
  - PASS: TestR6_KillEachProcessAtEachStage/the_whole_host (37.65s)
--- PASS: TestR5_ReaperEnforcesTheDeadlineAlone (6.74s)
--- PASS: TestR7_HostRefusesToWorkWithoutItsFirewall (45.10s)
--- PASS: TestRuns (22.31s)
  - PASS: TestRuns/group (0.00s)
      - PASS: TestRuns/group/TestR5_guest_that_ignores_termination (9.79s)
      - PASS: TestRuns/group/cancel (11.08s)
      - PASS: TestRuns/group/output_flood (11.17s)
      - PASS: TestRuns/group/bad_input (11.57s)
      - PASS: TestRuns/group/TestR8_out_of_memory_comes_from_host_evidence (12.67s)
      - PASS: TestRuns/group/reported_exit_code_decides (12.70s)
      - PASS: TestRuns/group/TestR1_no_credential_in_the_sandbox_or_its_output (14.04s)
      - PASS: TestRuns/group/TestR2_the_test_command_has_no_network (14.93s)
      - PASS: TestRuns/group/TestR3_two_tenants_side_by_side (21.27s)
--- PASS: TestR3_NoSandboxServedTwoRuns (0.03s)
ok  	agent-sandboxing/backend/internal/e2e	227.243s
```

Driver tests and probes, in a privileged container:

```
# gvisor
--- PASS: TestR7_HostCheckPasses (0.20s)
--- PASS: TestR6_TeardownOrderAndNothingLeft (2.05s)
--- PASS: TestR6_DestroyHandlesPartialCreation (0.56s)
--- PASS: TestR7_MissingProtectionStopsTheHost (3.25s)
--- PASS: TestUnpackSurvivesParallelCreation (15.95s)
--- PASS: TestMeasureProcessCost (10.18s)
--- PASS: TestBackgroundProcessesEndWithTheirCommand (2.97s)
--- PASS: TestR5_SystemCallsAndIdentity (3.56s)
--- PASS: TestR2_LinkIsDownUntilBound (4.46s)
--- PASS: TestR2_NoPathExceptTheProxy (10.13s)
--- PASS: TestR5_ForkBombIsContainedAndTheRunGoesOn (11.87s)
--- PASS: TestR1_SeededMarkersAreNotInTheSandbox (2.70s)
--- PASS: TestR5_MemoryLimitKillsTheWholeSandbox (15.46s)
--- PASS: TestR3_NeighboursCannotSeeEachOther (4.47s)
--- PASS: TestR4_ExportFromALiveSandbox (1.95s)
--- PASS: TestR5_GuestThatIgnoresTerminationIsKilled (2.96s)
--- PASS: TestUnpackIsConfined (12.10s)
--- PASS: TestR5_DiskInodesAndDescriptors (35.81s)

# runc-dev
--- PASS: TestR7_HostCheckPasses (0.12s)
--- PASS: TestR6_TeardownOrderAndNothingLeft (1.40s)
--- PASS: TestR6_DestroyHandlesPartialCreation (0.77s)
--- PASS: TestR7_MissingProtectionStopsTheHost (1.97s)
--- PASS: TestUnpackSurvivesParallelCreation (16.00s)
--- PASS: TestMeasureProcessCost (8.33s)
--- PASS: TestR1_SeededMarkersAreNotInTheSandbox (1.62s)
--- PASS: TestR5_SystemCallsAndIdentity (2.23s)
--- PASS: TestR2_LinkIsDownUntilBound (3.08s)
--- PASS: TestR4_ExportFromALiveSandbox (1.84s)
--- PASS: TestBackgroundProcessesEndWithTheirCommand (1.60s)
--- PASS: TestR3_NeighboursCannotSeeEachOther (5.06s)
--- PASS: TestR2_NoPathExceptTheProxy (4.89s)
--- PASS: TestR5_GuestThatIgnoresTerminationIsKilled (4.92s)
--- PASS: TestR5_ForkBombIsContainedAndTheRunGoesOn (3.67s)
--- PASS: TestR5_MemoryLimitKillsTheWholeSandbox (10.67s)
--- PASS: TestR5_DiskInodesAndDescriptors (16.14s)
--- PASS: TestUnpackIsConfined (22.85s)
```

## Raw output of the load tests

```
== gvisor, cold, one at a time
runs 60 in 39 s (1.55 per second), failed 0
start, cold:    n=60 p50=279 p95=556 p99=960 max=960 ms
start, warm:    none
request to end: n=60 p50=621 p95=1048 p99=1352 max=1352 ms
== gvisor, warm, one at a time
runs 60 in 43 s (1.38 per second), failed 0
start, cold:    none
start, warm:    n=60 p50=44 p95=105 p99=162 max=162 ms
request to end: n=60 p50=316 p95=624 p99=824 max=824 ms
== runc-dev, cold, one at a time
runs 60 in 21 s (2.92 per second), failed 0
start, cold:    n=60 p50=123 p95=198 p99=407 max=407 ms
start, warm:    none
request to end: n=60 p50=318 p95=523 p99=615 max=615 ms
== runc-dev, warm, one at a time
runs 60 in 43 s (1.40 per second), failed 0
start, cold:    none
start, warm:    n=60 p50=54 p95=154 p99=190 max=190 ms
request to end: n=60 p50=327 p95=445 p99=780 max=780 ms

== 32 sandboxes of 1 vCPU and 256 MiB
host container: 428.1MiB / 2.5GiB CPU 23.73%
requested 32, running at the same time 32, results map[succeeded :32]
== 96 sandboxes of 1 vCPU and 256 MiB
host container: 1.201GiB / 2.5GiB CPU 52.71%
requested 96, running at the same time 96, results map[succeeded :96]
== 160 sandboxes of 1 vCPU and 256 MiB
host container: 1.96GiB / 2.5GiB CPU 68.55%
requested 160, running at the same time 160, results map[succeeded :160]
== 192 sandboxes of 1 vCPU and 256 MiB
host container: 2.325GiB / 2.5GiB CPU 59.08%
requested 192, running at the same time 192, results map[succeeded :192]
== 224 sandboxes of 1 vCPU and 256 MiB
host container: 2.494GiB / 2.5GiB CPU 817.19%
loadgen: waiting: context deadline exceeded

== 1 run per second for 10m, 4 slots, pool of 2
runs 600 in 600 s (1.00 per second), failed 0
start, cold:    none
start, warm:    n=600 p50=37 p95=180 p99=373 max=460 ms
request to end: n=600 p50=311 p95=618 p99=885 max=1222 ms
```
