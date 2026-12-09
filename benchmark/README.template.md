# Agent Sandboxing

A Go service that runs untrusted code for AI agents, built with gVisor, PostgreSQL and Redis. Every run gets its own sandbox that is used once, holds no secrets, reaches only what an operator allowed, and is destroyed afterwards.

**The problem.** An agent that reviews a pull request has to run its install script and its tests. That code is written by a stranger. It can look for credentials, call the cloud metadata address, attack the kernel, fill the machine, or leave a file that hurts whoever opens it.

**Contents:** [From problem to design](#from-a-simple-problem-to-the-design) · [Architecture](#system-architecture--design) · [Design metrics](#design-metrics) · [Benchmarks](#performance-benchmarks--results) · [Trade-offs](#design-trade-offs) · [Features](#features) · [Quick start](#quick-start) · [API](#api) · [Testing](#testing) · [Limits](#known-limits)

## From a Simple Problem to the Design

The problem sounds simple: *run the tests of a pull request and return the result.* The simple answer is one command, `docker run node npm test`. Asking "what would a hostile author do?" breaks that answer step by step, and each step adds one part of the design.

```mermaid
%%{init: {"look": "handDrawn", "theme": "neutral"}}%%
flowchart TB
  s0[Just run it<br/>in a container] -->|kernel bug<br/>reaches the host| s1[Second kernel:<br/>gVisor]
  s1 -->|code steals<br/>the registry token| s2[Proxy adds the token<br/>outside the sandbox]
  s2 -->|fork bomb, full disk,<br/>endless loop| s3[Limits enforced<br/>by the host]
  s3 -->|exported file is<br/>a link to a secret| s4[Freeze, then check<br/>the open file]
  s4 -->|host process crashes<br/>in the middle| s5[Reaper and<br/>recorded steps]
  s5 -->|every start<br/>is slow| s6[Warm pool]
```

### 1. Ask what breaks the simple version

| If the stranger's code... | the simple version... | so the design has |
|---|---|---|
| attacks the kernel | loses the whole host | gVisor, a second kernel in user space |
| looks for tokens in env, files and memory | gives them away | no credential in the sandbox; the proxy adds it outside |
| calls the cloud metadata address | may hand out cloud access | no route, a host firewall, and a proxy that checks the real address |
| starts thousands of processes | slows down every other user | limits by the host's cgroup and the sandbox's kernel |
| exports a link to `/etc/shadow` | reads the host's file | freeze first, then check the *open* file, never its name |
| prints "all tests passed" | believes it | output is a claim, never evidence |

### 2. Check the important assumptions before building

| Question | What was found | Effect on the design |
|---|---|---|
| Does gVisor work without hardware virtualisation, inside a container? | Yes, including limits, freeze and kill | gVisor became the default |
| Who counts processes in gVisor? | Read in its source code: the usual container limit counts gVisor's own *host threads*, not the code's processes | Two limits: a soft one inside, a hard one on the host |
| Can a sandbox be frozen and killed as a whole? | Yes, the kernel confirms both | Export happens while the sandbox is frozen |
| Would a microVM work here? | The hardware support is there, but a microVM was not tried. It needs its own kernel, disk, channel and export path | Left out, with room for it in the driver interface |

### 3. Let the tests find what thinking missed

These are real faults that testing found in this project:

| What the test showed | Cause | Fix |
|---|---|---|
| A fork bomb ended the whole sandbox instead of failing softly | One process costs gVisor 3.3 to 4.1 MiB, so the fixed limit of 256 processes filled 256 MiB first | The process limit grows with the memory limit |
| Processes of one sandbox counted against its neighbour | All sandboxes shared one user ID | Every sandbox has its own user ID |
| 1 of 160 runs failed under load | A helper was killed whenever an unrelated thread ended | Setting removed; a test now repeats the case 150 times |
| Valid archives were refused | The compression check compared the wrong numbers | It measures the real decompressed stream |
| One alert was always on, another missed the first failure | A metric without a filter; a counter that did not exist before the first failure | Both fixed, with tests for the rules |

### 4. Measure, change one thing, measure again

Four setups ran under the same load. The results are in [Benchmarks](#performance-benchmarks--results).

## System Architecture & Design

### High-Level Overview

```mermaid
%%{init: {"look": "handDrawn", "theme": "neutral"}}%%
flowchart LR
  agent([AI agent]) --> api[API]
  api --> pg[(PostgreSQL)]
  pg --> worker[Worker] --> redis[(Redis queue)]
  redis --> hostd[Sandbox host]
  hostd --> sb[Sandbox<br/>one run only]
  sb -->|install step only| proxy[Proxy]
  proxy --> reg[Package registry]
  hostd --> files[(Exported files<br/>always untrusted)]
```

| Part | Job | Trusted? |
|---|---|---|
| API | Checks the request, reserves quota, stores the run | Partly: it has no access to the host |
| Worker | Moves stored runs to the queue, deletes old data | Partly |
| Sandbox host (`hostd`) | Pool, sandboxes, time limits, export, cleanup | Yes |
| Proxy | The only way out; adds credentials outside the sandbox | Yes |
| Reaper | Separate process that stops late runs and removes leftovers | Yes |
| Everything inside the sandbox | Runs the stranger's code | **No** |

### Authentication & Creating a Run

```mermaid
%%{init: {"look": "handDrawn", "theme": "neutral"}}%%
flowchart LR
  c([Agent]) -->|token + run request| a[API]
  a --> t{Token valid?}
  t -->|no| e1[401]
  t -->|yes| p{Allowed by the<br/>operator's policy?}
  p -->|no| e2[400]
  p -->|yes| q{Quota free?}
  q -->|no| e3[Quota exceeded]
  q -->|yes| tx[One transaction:<br/>run + quota + outbox row]
  tx --> ok[202 with run ID]
  n["The tenant comes only from the token.<br/>The caller picks names of policies and<br/>can never write one."]
```

### Run Deep Dive

```mermaid
%%{init: {"look": "handDrawn", "theme": "neutral"}}%%
sequenceDiagram
  autonumber
  participant P as PostgreSQL
  participant W as Worker
  participant R as Redis
  participant H as Sandbox host
  participant S as Sandbox
  participant X as Proxy
  W->>P: Read new outbox rows
  W->>R: Queue the run ID
  R->>H: Run ID, only if a slot is free
  H->>P: Claim the run (only one host can win)
  H->>S: Take a clean sandbox, unpack the input
  H->>X: Allow this sandbox, with its policy
  H->>S: Link up, run install
  S->>X: Request
  X-->>S: Reply, or a refusal
  H->>S: Link removed, run tests offline
  H->>H: Freeze, revoke, export, kill, wipe, confirm
  H->>P: Store the result, then give the quota back
```

### Network: the Only Way Out

```mermaid
%%{init: {"look": "handDrawn", "theme": "neutral"}}%%
flowchart LR
  g[Untrusted code] -->|metadata address, DNS,<br/>IPv6, other hosts| fw{Host firewall}
  fw --> drop[Dropped and counted]
  g -->|proxy address only| px[Proxy]
  px --> c1{Host, method and<br/>path allowed?}
  c1 -->|no| d1[Refused]
  c1 -->|yes| c2{Real address<br/>public or pinned?}
  c2 -->|no| d1
  c2 -->|yes| cred[Add the credential<br/>outside the sandbox] --> up[Registry]
  up --> scan{Credential<br/>in the reply?}
  scan -->|yes| d1
  scan -->|no| g
```

### Exporting Files

```mermaid
%%{init: {"look": "handDrawn", "theme": "neutral"}}%%
flowchart LR
  f[Freeze the sandbox] --> o[Open the file<br/>without following links]
  o --> k{Normal file,<br/>inside the workspace,<br/>within the size limit?}
  k -->|no| r[Rejected with a reason]
  k -->|yes| pa{Patch touches CI, hooks<br/>or secrets?}
  pa -->|yes| r
  pa -->|no| s[(Stored as untrusted)]
```

### Cleanup and Crash Recovery

```mermaid
%%{init: {"look": "handDrawn", "theme": "neutral"}}%%
flowchart LR
  a[1 Freeze] --> b[2 Revoke access] --> c[3 Export] --> d[4 Kill] --> e[5 Wipe] --> f[6 Confirm nothing is left] --> g[7 Release quota]
  h[hostd crashes] -.-> l[Lease runs out] -.-> r[Reaper repeats<br/>every step safely] -.-> f
```

Each step is recorded, so another process can carry on where a crashed one stopped. A sandbox never goes back to the pool:

```mermaid
%%{init: {"look": "handDrawn", "theme": "neutral"}}%%
stateDiagram-v2
  [*] --> creating
  creating --> ready: checks pass
  ready --> bound: claimed by one run
  creating --> tearing_down: check failed
  ready --> tearing_down: too old
  bound --> tearing_down: finished, failed, cancelled, late
  tearing_down --> destroyed: cleanup confirmed
  destroyed --> [*]
```

### Database Design

```mermaid
%%{init: {"look": "handDrawn", "theme": "neutral"}}%%
erDiagram
  tenant_quotas ||--o{ runs : limits
  inputs ||--o{ runs : "is unpacked for"
  runs ||--|{ run_commands : "install, test"
  runs ||--|| quota_reservations : holds
  runs |o--o| sandboxes : "runs in one, once"
  sandboxes ||--o| capabilities : "has access key hash"
  hosts ||--o{ sandboxes : owns
  runs ||--o{ run_events : "state changes"
  runs ||--o{ security_events : "seen by the host"
  runs ||--o{ artifacts : exports
  runs ||--o{ outbox : "is queued by"
```

| Table | Purpose |
|---|---|
| `runs`, `run_commands` | One row for every run, and its install and test commands |
| `sandboxes`, `hosts` | State, lease and cleanup steps of every sandbox |
| `quota_reservations`, `tenant_quotas` | What a tenant holds and may hold |
| `capabilities` | Hash and expiry of a sandbox's access key, never the key itself |
| `security_events`, `run_events` | What the host saw; state changes for users (one partition per day) |
| `inputs`, `artifacts` | Uploaded archives and exported files, always untrusted |
| `outbox` | Messages waiting for the queue |

**PostgreSQL** is the source of truth. Triggers enforce the most important rules: a sandbox is never reused, and quota is never released before the cleanup is confirmed. Row-level security separates the tenants. **Redis** holds only the queue, rate limits and live output, all of which can be lost and rebuilt or done without.

## Design Metrics

### Targets the design was made for

These are calculations for a production cluster, **not measurements**.

| Quantity | Calculation | Result |
|---|---|---|
| Runs per day | given | 20,000 |
| Average start rate | 20,000 / 1,440 minutes | 13.9 per minute |
| Peak start rate | given, 7.2 times the average | 100 per minute (1.67 per second) |
| Sandboxes at the same time | 100 per minute × 3 minutes per run | 300 |
| Hosts (64 vCPU, 256 GB) | (300 + 20 warm) / 30 per host, plus 1 spare | 12 |
| Database writes at peak | 1.67 per second × about 40 writes | about 67 per second |
| Proxy traffic at peak | 1.67 per second × 50 requests × 300 KB | about 200 Mbit/s |
| Output logs kept | 2 GB per day × 14 days | 28 GB |
| Exported files kept | 4 GB per day × 30 days | 120 GB |

### Measured on one laptop

{{SUMMARY}}

## Performance Benchmarks & Results

### How it was tested

The same six steps ran against four setups of the service. An "agent" is one user who starts a run, waits for its result, and starts the next one. Each step lasts 20 seconds plus the time to finish waiting runs. The sandboxed command does nothing, so the numbers show the cost of the *service*, not of a real test suite.

| Setup | Slots (sandboxes at once) | Warm pool |
|---|---|---|
| **P1** Baseline | 4 | none |
| **P2** Warm pool | 4 | 4 |
| **P3** More slots | 16 | none |
| **P4** Slots and pool | 16 | 16 |

Every comparison below is between setups at the **same** number of agents. The laptop (16 logical CPUs, 16 GB of memory) was running other projects at the same time, so P1 ran again at the end to show how much the machine itself changes. A separate clock ran beside every test to notice when the whole machine stood still.

{{TABLES}}

### Other measurements

| Measurement | Result |
|---|---|
| gVisor start, one at a time, cold | p50 279 ms, p95 556 ms, p99 960 ms |
| gVisor start, one at a time, warm | p50 44 ms, p95 105 ms, p99 162 ms |
| Plain container start (development only), cold | p50 123 ms, p95 198 ms, p99 407 ms |
| Idle sandboxes at the same time | 192 in a 2.5 GiB host container; 224 was too many |
| One run per second for 10 minutes | 600 of 600 succeeded, nothing left behind |
| Cleanup after killing a process | all 10 cases recovered, no sandbox or quota left behind |

Raw data: [benchmark/results](benchmark/results). Method and more output: [docs/RESULTS.md](docs/RESULTS.md).

## Design Trade-offs

### Overview

| Area | Chosen | Main reason |
|---|---|---|
| Isolation | gVisor, one sandbox for one run | A second kernel without special hardware |
| Data | PostgreSQL decides, Redis signals | No lost runs |
| Network | One path, only during install | Most of a run cannot send data anywhere |
| Credentials | Added by the proxy, outside | Nothing to steal inside |
| Failure | Refuse or clean up, never fall back | A weaker sandbox without a warning is worse than none |

### Trade-Off #1: gVisor instead of containers or microVMs

**Decision**: Run every sandbox under **gVisor**, which answers the code's system calls in its own user-space kernel.

**Reasoning**:
- **A normal container shares the host's kernel.** One kernel bug would give a stranger the host.
- **A microVM is stronger**, but needs hardware virtualisation, its own kernel, disk and communication channel.
- **gVisor needs neither**, and still puts a second kernel between the code and the host.

**Trade-offs**:
- Measured cold start is 279 ms, against 123 ms for a plain container.
- A bug in gVisor together with one in the host kernel would still break out.
- The driver interface leaves room for a microVM later.

---

### Trade-Off #2: Warm Pool instead of Snapshots

**Decision**: Keep a few **fully started, empty sandboxes** ready, and never restore one from a memory snapshot.

**Reasoning**:
- **Faster start**: 44 ms instead of 279 ms when runs come one at a time.
- **No copied secrets or random numbers**: a snapshot would give every sandbox the same starting state.

**Trade-offs**:
- Waiting sandboxes hold memory, about 12.5 MiB each.
- A burst empties the pool, and later runs start cold. The benchmarks above show this.

---

### Trade-Off #3: PostgreSQL Decides, Redis Only Signals

**Decision**: Store the run, its quota and its message in **one PostgreSQL transaction** (outbox pattern). Redis only carries the run's ID.

**Reasoning**:
- **No lost runs**: if Redis is wiped, waiting runs are queued again from PostgreSQL.
- **Repeats are harmless**: claiming a run is a conditional update, so only one host can win.

**Trade-offs**:
- The relay adds a small delay to every run.
- PostgreSQL gets every write and is the part to scale first.

---

### Trade-Off #4: Separate Processes for Host, Proxy and Reaper

**Decision**: Three processes instead of one, and the proxy runs as its own user.

**Reasoning**:
- **The process that starts hostile code never sees a credential.**
- **The reaper still enforces deadlines** when `hostd` has crashed or hangs.

**Trade-offs**:
- More parts to start, watch and test. Killing each of them is part of the test suite.

---

### Trade-Off #5: Plain HTTP to the Proxy instead of Opening TLS

**Decision**: The sandbox sends plain HTTP over its private link. The **proxy** speaks TLS to the outside.

**Reasoning**:
- **The proxy can check every path** and add credentials without a fake certificate authority.
- **There is no CA key** that could be stolen.

**Trade-offs**:
- Tools need an `http://` registry address. A tool that insists on a `CONNECT` tunnel is refused.

---

### Trade-Off #6: Network Only During Install

**Decision**: The network link exists **only for the install step**. Tests run offline.

**Reasoning**:
- **Install needs a registry, tests usually don't.** Most of the run cannot send data anywhere.

**Trade-offs**:
- Tests that need the internet fail.
- An install script can still hide data in a request that the policy allows.

---

### Trade-Off #7: Freeze and Revoke before Kill

**Decision**: Freeze first, then revoke access, export, kill, wipe, confirm, and **release quota last**.

**Reasoning**:
- **Frozen code cannot swap a file** while it is being checked.
- **Access ends before the sandbox does**, so nothing can use it in the last moment.
- **Quota released late** means that a failed cleanup can never overload the host.

**Trade-offs**:
- A slot stays busy during cleanup: 0.2 s on average, at most 2.5 s in the 10-minute test.
- After losing a whole host, quota stays held for about a minute.

---

### Trade-Off #8: Never Repeat a Run Automatically

**Decision**: If a host dies after a run got its sandbox, the run ends as `infra_error` and is **not** repeated.

**Reasoning**:
- **Hostile code may already have used the network.** It should not get a second attempt for free.

**Trade-offs**:
- The caller has to decide about trying again.
- A run that has no sandbox yet *is* queued again, because nothing hostile has run.

---

### Trade-Off #9: No Docker API

**Decision**: `hostd` drives gVisor's `runsc` **directly**.

**Reasoning**:
- **The Docker socket gives full control of a host.** It must not be near hostile code.
- Direct control over freezing and limits.

**Trade-offs**:
- More of our own code for network, limits and cleanup, and more tests for it.

---

## Product Decision: Never Say "Safe"

**Decision**: Exported files are always marked **untrusted**, also after passing every check. Exit codes are called `reported_exit_code`.

**Reasoning**:
- The code inside the sandbox can lie about its own result.
- A patch can pass every check and still be malicious. A green "safe" label would stop people from reading it.

**Trade-off**: The user gets a less comfortable answer, but an honest one. A person must review the patch.

## The Eight Security Rules

Each rule has at least one test named after it. They are listed in [docs/PROGRESS.md](docs/PROGRESS.md).

| Rule | Meaning |
|---|---|
| R1 | No real credential ever exists inside the sandbox |
| R2 | The code reaches nothing except through the proxy |
| R3 | A sandbox used by one run is never reused |
| R4 | An exported file is never a link and never escapes |
| R5 | Every limit is enforced outside the code's control |
| R6 | Access ends before the sandbox does; quota returns only after confirmed cleanup |
| R7 | If a protection is missing, refuse to start |
| R8 | Output from the sandbox is never evidence |

## Features

**Core**
- Runs install and test commands of an untrusted project, with live output
- Exports chosen files after strict checks
- Cancel at any time; repeated requests with the same `Idempotency-Key` create only one run

**Security**
- No credential in the sandbox, and one inspected way out
- Limits on CPU, memory, processes, files, disk, output and time
- Tenants separated by token, by query and by row-level security in the database
- Rate limits and quotas for every tenant

**Reliability**
- Recovers when the API, worker, host, proxy or reaper process crashes, without leaving a sandbox or quota behind. A run that was hit ends as `infra_error` and is not repeated
- Refuses to start when a protection is missing
- Keeps waiting runs when Redis is lost

**Developer experience**
- One command to start, one command for the demo
- Load generator, attack tests and kill tests included
- API documentation that a test compares with the real routes

## Technology Stack

| Area | Used |
|---|---|
| Language | Go 1.27 |
| Isolation | gVisor (`runsc`), cgroups v2, network namespaces, nftables |
| Data | PostgreSQL 17 with row-level security, Redis 8 with Asynq |
| Observability | Prometheus metrics and alert rules, OpenTelemetry traces, structured logs |
| Testing | Go tests, Testcontainers, race detector, our own load generator |
| Delivery | Docker Compose, GitHub Actions |

## Quick Start

### Prerequisites

- Docker with Compose, on Linux or on Windows with WSL2 (x86-64)
- About 4 GB of free memory. The first build downloads about 400 MB
- Go 1.27 or later, only for development

No `.env` file is needed: the local setup has working, public development values. Never use them in production.

### Start and run the demo

```bash
git clone https://github.com/harizibamv/System_design.git
cd System_design
docker compose up -d --build --wait
docker compose --profile demo run --rm --build -T demo
```

The demo sends a hostile pull request. Its install script tries six attacks:

| Attack | Stopped by |
|---|---|
| Search env, files and memory for the credential | There is nothing to find |
| Reach the cloud metadata address | No route; the proxy refuses it as well |
| `CONNECT` tunnel to an outside host | Proxy |
| `mount` and `ptrace` | System call filter |
| Fork bomb | Process limit; the run goes on |
| Export a link to `/etc/shadow` | Export check |

The tests still finish, a clean patch is exported as *untrusted*, and the sandbox is destroyed. `docker compose down` stops everything.

## API

Interactive documentation: <http://127.0.0.1:18700/docs>. Get a token with `docker compose exec -T api ./sandbox token`.

| Method and path | Purpose |
|---|---|
| `POST /api/v1/inputs` | Upload a `.tar.gz` |
| `POST /api/v1/runs` | Create a run (`Idempotency-Key` required) |
| `GET /api/v1/runs` | List runs |
| `GET /api/v1/runs/{id}` | State, limits, reported exit codes |
| `POST /api/v1/runs/{id}/cancel` | Cancel |
| `GET /api/v1/runs/{id}/output` | Live output (server-sent events) |
| `GET /api/v1/runs/{id}/events` | State changes and security events |
| `GET /api/v1/runs/{id}/artifacts` | Exported and rejected files |
| `GET /api/v1/runs/{id}/artifacts/{artifact_id}` | Download, always marked untrusted |

```json
{
  "input_id": "0193...",
  "profile": "node",
  "egress_policy": "package-mirror",
  "install": { "argv": ["npm", "install"], "timeout_seconds": 60 },
  "test": { "argv": ["npm", "test"], "timeout_seconds": 60 },
  "limits": { "vcpu": 1, "memory_mib": 256 },
  "exports": ["out/patch.diff"]
}
```

## Testing

### Load test steps

| Step | Agents at the same time | Length |
|---|---|---|
| 1 Baseline | 5 | 20 s |
| 2 Light | 10 | 20 s |
| 3 Medium | 25 | 20 s |
| 4 Heavy | 50 | 20 s |
| 5 Stress | 100 | 20 s |
| 6 Peak | 200 | 20 s |

Each step also waits until all its runs have ended. Results are saved as JSON in `benchmark/results/`.

### Commands

Nothing except Go needs to be installed: Task runs from the pinned tools module.

```bash
go -C tools tool task check          # format, vet, lint, race, unit, integration, sandbox tests, vulnerabilities
go -C tools tool task test:failure   # attacks and kill tests (needs the running stack)
bash deploy/load.sh ladder p1-baseline 4 0    # one benchmark setup: name, slots, pool
bash deploy/load.sh all              # start times, concurrency, 10-minute run
python benchmark/report.py           # fills the tables in this README from the raw results
```

## Monitoring

- **Health:** `/livez` and `/readyz` on the API; Compose checks the services
- **Logs:** structured JSON with run and trace IDs, without secrets or personal data
- **Metrics:** start time, queue delay, warm pool, denials, limit hits, cleanup time and failures

`docker compose --profile metrics up -d` starts Prometheus on port 18704 with ten alert rules. [docs/RUNBOOK.md](docs/RUNBOOK.md) says what each alert means and what to do.

## Project Structure

```
apps/backend/
├── cmd/sandbox/         # One binary: api, worker, migrate, host, hostd, proxy, reaper, check
├── cmd/sandbox-guest/   # The small agent inside the sandbox
├── cmd/demo/            # The hostile pull request
├── cmd/loadgen/         # Load generator
└── internal/
    ├── hostd/           # Pool, runs, reaper
    ├── hostops/         # gVisor, limits, network, unpacking
    ├── proxy/           # The only way out
    ├── gate/            # Checks on exported files
    ├── repository/      # SQL
    └── service/         # Business rules
benchmark/               # Raw benchmark results and the report script
deploy/                  # Images, policies, alerts, load tests
docs/                    # Design, results, threat model, runbook
```

## Known Limits

- One privileged host container on one machine. Production needs dedicated hosts, a real vault and TLS to the database.
- An install step can misuse a request that its policy allows, and can hide data in it.
- A clean patch can still be malicious. A person must review it.
- Eight of the ten alert rules have no test of their own.
- x86-64 only. One profile (`node`).

More in the [threat model](docs/THREAT_MODEL.md). The full design is in [docs/DESIGN.md](docs/DESIGN.md).

## Acknowledgments

- The architecture follows a set of sandboxing diagrams by **Akshay Shinde** ([@ConsciousRide](https://x.com/ConsciousRide)). The diagrams are not in this repository.
- The service structure started from [go-boilerplate](https://github.com/sriniously/go-boilerplate) (MIT, see `LICENSE.boilerplate`).
- The layout of this README was inspired by [Real-Time-Chat-App](https://github.com/MonarchRyuzaki/Real-Time-Chat-App).
