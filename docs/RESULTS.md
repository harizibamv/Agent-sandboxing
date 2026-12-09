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

RATE_SECTION
