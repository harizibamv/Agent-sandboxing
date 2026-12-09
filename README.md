# Agent Sandboxing

A Go service that runs untrusted code for AI agents.

An agent that reviews a pull request has to run its install script and its tests. That code is written by a stranger. It can look for
credentials, call the cloud metadata address, attack the kernel, fill the machine, or leave a file that hurts whoever opens it. This
service runs such code in a sandbox that is used once, holds no secrets, reaches only what an operator allowed, and is destroyed afterwards.

## Quick start

You need Docker with Compose, on Linux or on Windows with WSL2 (x86-64). The first build downloads about 400 MB.

```bash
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
| Export a link to `/etc/shadow` | Artifact gate |

The tests still finish, a clean patch is exported as *untrusted*, and the sandbox is destroyed. The API documentation is at
<http://127.0.0.1:18700/docs>; `docker compose exec -T api ./sandbox token` prints a token for it.
`docker compose down` stops the stack.

## How it works

```mermaid
flowchart LR
  agent[Agent] -->|token, run request| api[API]
  api --> pg[(PostgreSQL<br/>state, quota, outbox)]
  pg --> worker[Worker] -->|run ID| redis[(Redis)]
  subgraph host[Sandbox host]
    hostd[hostd<br/>pool, runs, teardown]
    reaper[reaper<br/>deadlines, orphans]
    proxy[proxy<br/>policy, credentials]
    subgraph sb[Sandbox: gVisor, one run only]
      guest[guest agent<br/>hostile code]
    end
  end
  redis --> hostd
  hostd <-->|two pipes| guest
  guest -->|only during install| proxy
  proxy -->|adds the credential| mirror[Package registry]
  hostd -->|freeze, check, export| blobs[(Artifacts<br/>always untrusted)]
  reaper -.-> sb
```

1. The API checks the request against policies that an operator defined, reserves quota and writes the run and its message in one transaction.
2. `hostd` claims the run and gives it a clean sandbox: a gVisor kernel, its own user ID, a read-only root and hard limits from the host's cgroup.
3. The network link is up only for the install step, and leads only to the proxy. The proxy adds the credential outside the sandbox.
4. At the end the sandbox is frozen, its access is revoked, the requested files are read safely, and everything is killed and wiped. Quota comes back only after the cleanup was confirmed.
5. The reaper is a separate process. It enforces deadlines and removes what a crashed `hostd` left.

## Main decisions

- **gVisor by default.** It needs no nested virtualisation. A microVM is a stronger boundary for hostile tenants; the driver interface leaves room for one.
- **PostgreSQL is the source of truth.** Database triggers enforce the most important rules: a sandbox is never reused, and quota is never released early.
- **No Docker socket near hostile code.** `hostd` drives `runsc` directly.
- **Refuse, never fall back.** If the firewall, a cgroup controller or the exact gVisor version is missing, the host takes no work.
- **Guest output is a claim, never evidence.** Security events come from host components only.

The reasons, and what was rejected, are in [docs/DESIGN.md](docs/DESIGN.md).

## Results

Measured on one laptop that was running other projects too. [docs/RESULTS.md](docs/RESULTS.md) has the method, the conditions and the raw output.

| Measurement | Result |
|---|---|
| gVisor start, cold | p50 279 ms, p95 556 ms, p99 960 ms |
| gVisor start, warm | p50 44 ms, p95 105 ms, p99 162 ms |
| Idle sandboxes at the same time | 192 in a 2.5 GiB host container; 224 was too many |
| One run per second for 10 minutes | 600 of 600 succeeded, 0 orphans |

## Known limits

- One privileged host container on one machine. Production needs dedicated hosts, a real vault and TLS to the database.
- An install step can misuse a request that its policy allows, and can hide data in it.
- A clean patch can still be malicious. A person must review it.
- After a loss of the whole host, quota stays held until the leases have expired (about a minute).
- x86-64 only. One profile (`node`).

More in the [threat model](docs/THREAT_MODEL.md).

## Development

Go 1.27 or later. Nothing else needs to be installed: Task runs from the pinned tools module.

```bash
go -C tools tool task --list
go -C tools tool task check          # format, vet, lint, race, unit, integration, sandbox tests, vulnerabilities
go -C tools tool task test:failure   # all probes and kill tests (needs the stack; takes about 5 minutes)
bash deploy/load.sh                  # load tests
```

[docs/PROGRESS.md](docs/PROGRESS.md) lists the test for every rule. [docs/RUNBOOK.md](docs/RUNBOOK.md) covers alerts and recovery.

## Credit

The architecture follows a set of sandboxing diagrams by **Akshay Shinde** ([@ConsciousRide](https://x.com/ConsciousRide)). The diagrams
are not in this repository. The service structure started from [go-boilerplate](https://github.com/sriniously/go-boilerplate)
(MIT, see `LICENSE.boilerplate`).
