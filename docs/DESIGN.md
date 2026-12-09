# Agent Sandboxing: design

Status: **approved** on 2026-12-28 (the user asked for the prompt to be implemented end to end).

Every number here is labelled as one of:

- **Target**: what the architecture should reach on a real cluster.
- **Assumption**: a planning input that nobody has measured.
- **Measured**: produced on this laptop. There are none yet; they will go in `docs/RESULTS.md`.

---

## 1. Phase 0 findings

### 1.1 Environment

| Item | Finding |
|---|---|
| CPU / RAM / disk | Ryzen 7 6800H, 16 logical CPUs, 15.2 GiB RAM, 27 GB free on C: |
| Go | 1.27.5 present |
| Task, tern, k6, golangci-lint, govulncheck | Not on PATH |
| WSL | WSL 3.0.5.0, kernel 6.18.58.1; `Ubuntu-24.04` is installed as version 2 |
| Docker Desktop | Installed, daemon not running |
| WSL start | Failed on the first attempt (Windows was out of commit memory). Works since 2026-12-28 |

### 1.2 Milestone 0: verified from real output

Observed on 2026-12-28 in a throwaway privileged container on Docker Desktop 26.1.1, kernel
6.18.58.1-microsoft-standard-WSL2.

| Question | Observed | Effect |
|---|---|---|
| cgroup v2 with `cpu`, `memory`, `pids`, freezer and `cgroup.kill` | All present; freeze reports `frozen 1`, kill reports `populated 0` | None |
| `runsc` with systrap | Works, release `20261228.0`. Three one-shot runs took 310 to 391 ms (a probe, not a benchmark) | Default driver confirmed |
| nftables, veth, network namespaces | All work (nftables 1.0.6) | None |
| gVisor inside a privileged container | Works, including limits, freeze and kill from the outer cgroup | D2 stands |
| `/dev/kvm` | Present; `runsc --platform=kvm` also works | A microVM tier is possible. It is not built: see D12 |

gVisor releases no longer contain a bare `runsc` file. They are a tarball in which `runsc` needs the
`gvisor-bin/` directory next to it, so the image installs the whole tarball, pinned by SHA-512.

### 1.3 Facts read from the gVisor source (commit `75fbf8e`)

| Fact | Consequence |
|---|---|
| `RLIMIT_NPROC` is enforced per user by the Sentry and returns `EAGAIN`, but only without `CAP_SYS_ADMIN` and `CAP_SYS_RESOURCE` | A fork bomb fails softly, and the tests can still run afterwards |
| OCI `pids.max` is applied to the **host** cgroup, where it counts Sentry threads, not guest processes | It is a backstop only, and must be set well above the guest limit |
| systrap panics on several host-side failures when it sets up threads | Reaching the host `pids.max` probably kills the whole sandbox. That is safe, but it ends the run |
| `--oci-seccomp` defaults to true, `--host-uds` to none, `--net-raw` to false | We still pass all three explicitly and test them, so a changed default cannot weaken us |

### 1.4 The boilerplate

I read all of the Go code in `apps/backend` at `ff3656a`. All
12 reported problems are real. I also found these:

| # | Extra problem | Fix |
|---|---|---|
| 13 | `extractValidationErrors` uses an unchecked type assertion, so any other error type panics | Use `errors.As` with a safe default |
| 14 | `url.QueryEscape` encodes a space in the database password as `+`, which is wrong in the user-info part of a URL | Build the DSN with `url.UserPassword` |
| 15 | `X-Request-ID` is accepted from the client with no limit on length or characters, then logged | Accept only a short safe pattern, otherwise generate one |
| 16 | The request logger is built before authentication runs, so it never carries the user ID | Add identity fields to the logger after authentication |
| 17 | `/status` returns raw database error text to anonymous callers | Return only a status; log the detail |
| 18 | The docs page loads an unpinned script from a CDN | Serve a pinned copy from the binary |
| 19 | The API and the migrator use the same database user, and a table owner bypasses row-level security | Separate roles for owner, API, worker and host |
| 20 | `.golangci.yml` enables `gosimple`, `stylecheck` and `typecheck`, which version 2 does not accept as linters | Update the file |
| 21 | Test setup sleeps in a retry loop | Use a proper wait strategy |

---

## 2. Requirements

**Goal.** Run hostile code for AI agents in a disposable environment, with strict limits, one
inspected network path and no real credentials, and let only checked files out.

**First use case.** Build and test an untrusted pull request whose install script attacks the
sandbox.

**Non-goals.** Writing a runtime, hypervisor or kernel filter; GPU, browser or Windows sandboxes;
new exploits; a frontend; Kubernetes, Terraform or multi-region deployment.

**This would be a failure even if the demo worked:**

- Falling back to a weaker sandbox without saying so.
- Reporting something the guest printed as proof that a protection worked.
- Mixing a target with a measurement.

### Rules

| ID | Rule | Main mechanism |
|---|---|---|
| R1 | No real credential in the sandbox | Only the proxy process can read them (section 7) |
| R2 | No address reachable except through the proxy | No route, nftables, proxy address filter |
| R3 | A sandbox is never reused | Database constraint and a one-way state machine |
| R4 | An export is never a link and never escapes | Freeze, then `openat2`, then checks on the open file |
| R5 | Limits are enforced outside the guest | Host cgroups, host timer, Sentry |
| R6 | Revoke before termination; release quota last | Ordered teardown with recorded steps |
| R7 | Refuse to start if a protection is missing | Host check at start-up, plus a check of each sandbox |
| R8 | Guest output is never evidence | Separate tables, types and writers |

---

## 3. Capacity arithmetic

### 3.1 Checking your numbers

| Quantity | Arithmetic | Result |
|---|---|---|
| Average start rate | 20,000 / 1,440 min | 13.9 per minute |
| Peak to average | 100 / 13.9 | 7.2 times |
| Average run length that fits at peak | 300 / 100 per minute | **3 minutes** |

**One correction to your assumptions.** The three targets agree only if a sandbox lives for 3
minutes on average, including start and teardown. If runs average 5 minutes, the same peak needs 500
sandboxes, not 300. At 300, extra runs get a clear "quota exceeded" answer or wait in the queue.

### 3.2 Hosts (target)

Assumptions: hosts have 64 vCPU and 256 GB; 4 vCPU and 16 GB are kept for the host; each sandbox adds
about 0.2 GB of overhead; CPU is not oversubscribed, because the tenants are hostile.

| Step | Arithmetic | Result |
|---|---|---|
| Demand | 300 × 2 vCPU, 300 × 4 GB | 600 vCPU, 1,200 GB |
| Per host by CPU | 60 / 2 | 30 |
| Per host by memory | 240 / 4.2 | 57 |
| Warm pool, whole cluster | 100 per minute × 5 s cold start = 8.3, doubled for bursts and rounded up | 20 |
| Hosts needed | (300 + 20) / 30 = 10.7 | 11 |
| **With one spare** | 11 + 1 | **12 hosts** |

CPU is the limit, and about half the memory sits idle. A host type with 2 GB per vCPU would be
cheaper. Allowing 2:1 CPU oversubscription would cut this to about 7 hosts, but neighbours could then
slow each other down.

### 3.3 Storage and traffic (target)

| Data | Assumption | Volume | Kept for |
|---|---|---|---|
| Runs | 1 row each | 7.3 million per year | 400 days |
| Run events | 15 per run | 300,000 per day; 27 million kept | 90 days |
| Security events | 5 per run | 100,000 per day; 18 million kept | 180 days |
| Output logs | 100 KB average, 1 MiB maximum | 2 GB per day; 28 GB kept | 14 days |
| Artifacts | 200 KB average, 10 MiB maximum | 4 GB per day; 120 GB kept | 30 days |
| Database writes at peak | 1.67 runs/s × about 40 writes | about 67 per second | n/a |
| Proxy at peak | 1.67 runs/s × 50 requests × 300 KB | 83 requests/s, about 200 Mbit/s | n/a |

One PostgreSQL primary with a standby is enough. Log and artifact bytes stay out of PostgreSQL.

### 3.4 This laptop

The Compose stack is capped at 3.6 GiB: PostgreSQL 512 MiB, Redis 128, API 256, worker 128, fake
upstreams 64, and the host service with all its sandboxes 2,560. With 256 MiB per sandbox (the smallest allowed),
expect roughly **10 at once**. That is an estimate, not a result, and it says nothing about 300.

---

## 4. Architecture

```mermaid
flowchart LR
  client[Client or agent] -->|JWT| api

  subgraph control[Control plane]
    api[API]
    worker[Worker: outbox relay, retention]
    pg[(PostgreSQL)]
    redis[(Redis)]
    blob[(Blob store)]
  end

  subgraph host[Sandbox host, Linux]
    hostd[Host service: pool, driver, timer, export]
    proxy[Egress proxy]
    reaper[Reaper]
    subgraph sbx[One sandbox: gVisor, own cgroup and netns]
      agent[Guest agent] --> code[Untrusted code]
    end
  end

  api --> pg
  api --> redis
  api --> blob
  worker --> pg
  worker --> redis
  redis -->|run queue| hostd
  hostd --> pg
  hostd --> blob
  hostd <-->|framed messages over pipes| agent
  hostd -->|attach, detach| proxy
  sbx -->|veth, only path out| proxy
  proxy --> secrets[(Credential store)]
  proxy --> up[Allowed upstreams]
  reaper --> pg
  reaper -->|sweeps| sbx
```

### 4.1 Processes

One binary, `sandbox`, with a subcommand for each role, so each one scales and restarts on its own.

| Command | Role | Runs as | Builds on Windows |
|---|---|---|---|
| `sandbox api` | HTTP API | non-root | yes |
| `sandbox worker` | Outbox relay, retention, partitions | non-root | yes |
| `sandbox migrate` | Database migrations, run as a separate step | database owner | yes |
| `sandbox hostd` | Pool, drivers, timers, teardown, export | root | no (`linux` build tag) |
| `sandbox proxy` | Egress and credential injection | own user | no |
| `sandbox reaper` | Finds and removes leftovers, separate from `hostd` | root | no |
| `sandbox check` | Reports host capabilities | root | no |
| `sandbox-guest` | Small static agent inside the sandbox | guest user | no |

### 4.2 Main flow

```mermaid
sequenceDiagram
  autonumber
  participant C as Client
  participant A as API
  participant P as PostgreSQL
  participant H as Host service
  participant X as Proxy
  participant G as Sandbox

  C->>A: POST /runs with Idempotency-Key
  A->>P: One transaction: run, quota reservation, outbox row
  A-->>C: 202 with run ID
  Note over P,H: Relay publishes the outbox row to the run queue
  H->>P: Claim run and bind a clean sandbox
  H->>G: Unpack input into the workspace
  H->>X: Attach interface, capability and policy
  H->>G: Link up, run install
  G->>X: Signed request
  X->>X: Check identity, signature, sequence, policy, address
  X-->>G: Reply, or a denial
  H->>X: Detach
  H->>G: Link removed, run tests offline
  H->>G: 1 Freeze
  H->>X: 2 Revoke, wait for acknowledgement
  H->>H: 3 Export through the artifact gate
  H->>G: 4 Terminate
  H->>H: 5 Wipe, 6 Confirm nothing is left
  H->>P: 7 Release quota, finish the run
```

### 4.3 Sandbox states

```mermaid
stateDiagram-v2
  [*] --> creating
  creating --> ready: checks pass
  ready --> bound: claimed by one run
  creating --> tearing_down: check failed
  ready --> tearing_down: too old or host draining
  bound --> tearing_down: finished, failed, cancelled, deadline
  tearing_down --> destroyed: cleanup confirmed
  destroyed --> [*]
```

No transition leads back to `ready`. A database trigger rejects any illegal change, so R3 does not
depend on Go code alone.

---

## 5. The sandbox

### 5.1 Drivers

```go
type Driver interface {
    Name() string
    Tier() IsolationTier                        // shared_kernel, user_kernel, micro_vm
    Check(ctx context.Context) (Capabilities, error)
    Create(ctx context.Context, spec Spec) (Instance, error)
    Freeze(ctx context.Context, id ID) error    // returns only once the freeze is confirmed
    Destroy(ctx context.Context, id ID) error   // safe to repeat
    List(ctx context.Context) ([]Instance, error)
}
```

- **`gvisor`** (default): `runsc` with systrap.
- **`runc-dev`**: a hardened container on the shared host kernel. It refuses to start when
  `SANDBOX_PRIMARY.ENV` is `production`, and every run it handles is marked `unsafe_for_hostile_code`.
- **`firecracker`**: not built, although `/dev/kvm` works here; see D12.

Both drivers use the same OCI bundle builder, so hardening is written and tested once. Neither needs
the Docker socket.

### 5.2 Hardening and who enforces it

| Protection | Setting | Enforced by |
|---|---|---|
| User | Non-root UID and GID, different for every sandbox on the host, `no_new_privs`, no setuid files in the image | Sentry |
| Capabilities | All sets empty | Sentry |
| System calls | Default-deny list; blocks ptrace, mount, bpf, kexec, io_uring, raw sockets | Sentry, plus gVisor's own host filter |
| Root filesystem | Read-only | Host and Sentry |
| `/workspace` | tmpfs, 512 MiB, 10,000 inodes, `nosuid,nodev` | Host kernel |
| `/tmp` | tmpfs, bounded, `noexec,nosuid,nodev` | Sentry, charged to the host cgroup |
| CPU | `cpu.max` | Host cgroup |
| Memory | `memory.max`, `memory.swap.max=0`, `memory.oom.group=1` | Host cgroup |
| Processes, soft | `RLIMIT_NPROC`: 1 per 5 MiB of memory, from 64 to 256; gives `EAGAIN`. Measured: a small process costs gVisor 3.3 to 4.1 MiB, so a fixed 256 ran a 256 MiB sandbox out of memory first | Sentry |
| Processes, hard | `pids.max`, 2,048. The fork bomb peaked at 140 to 200 host threads | Host cgroup |
| Open files | `RLIMIT_NOFILE` 1,024 | Sentry |
| Time | Limit per command and per run | Host timer |
| Output | 1 MiB per run, then discarded and marked as truncated | Host service |

The Sentry is a kernel the guest does not control, so it satisfies R5. Under `runc-dev` the same
settings are enforced by the shared host kernel, which is why that driver is for development only.

**Refusing to start (R7).** `hostd` checks the host at start-up and will not register if a required
item is missing. After creating each sandbox, it reads the cgroup limits, nftables rules and mounts
back from the host. If any differ from the request, the sandbox is destroyed and never becomes
`ready`.

### 5.3 Command channel

gVisor has no vsock, so the channel is the stdin and stdout pipes of the guest agent. Only `hostd`
holds the other ends. Nothing on the host listens, so there is no socket for the guest to attack.

- Frames have a 4-byte length and strict JSON; unknown fields are rejected. Maximum size is 64 KiB.
- Host to guest: `run_cmd`, `status`, `stop`. Guest to host: `hello`, `output`, `exited`, `status_reply`.
- Each frame has a sequence number and an HMAC with a key made for that sandbox. This stops messages
  from being mixed up between sandboxes or replayed.
- Three bad frames close the channel and end the run.

**Limit of this channel.** The untrusted code uses the same UID as the agent, because dropping all
capabilities prevents switching users. The agent marks itself non-dumpable, but we assume it can be
taken over. It then gains only the ability to lie about output and exit codes, which R8 already
treats as untrusted. The API therefore calls the value `reported_exit_code`.

---

## 6. Network

- Each sandbox has its own network namespace and one veth pair with a /30 address. It has no default
  route, no DNS server and no IPv6.
- On the host side, nftables allows TCP to that sandbox's proxy address and port. Everything else is
  counted and dropped, and forwarding is off.
- The proxy opens a separate listener for each sandbox, tied to its interface. **The listener that
  receives a connection is the identity.** Headers claiming an identity are removed.
- After the install step the host detaches the proxy and removes the link, so tests run offline.

**How the proxy handles a request:**

1. Find the sandbox from the listener. Check that its lease and capability are valid.
2. Verify the signature and that the sequence number is new.
3. Refuse `CONNECT`, upgrades, ambiguous framing and oversized requests.
4. Match host, method and normalised path against the allow-list. Default is deny.
5. Resolve the name itself. Reject the whole answer if **any** address is private, loopback,
   link-local, metadata, multicast, or an IPv6 form that wraps one of these.
6. Connect to the exact address that was checked, and verify TLS against the host name.
7. Add the credential to the upstream request only.
8. Never follow redirects. If the target is allowed, return it, and the guest must send a new signed
   request. Otherwise deny it.
9. Remove sensitive reply headers, and stop the reply if it contains the credential bytes.

**No TLS interception.** The guest sends plain HTTP over its private link, and the proxy uses TLS to
the upstream. This is the "protocol-aware gateway" option in diagram 5, and it needs no certificate
authority. Tools must be configured with an `http://` registry address; a tool that insists on
`CONNECT` is refused.

**Internal mirrors.** An internal package mirror normally has a private address, which step 5 blocks.
An operator can pin an exact address to one allow-list entry. Tenants cannot, and loopback,
link-local and metadata addresses can never be pinned. The local fake upstreams use this.

---

## 7. Credentials

- Real credentials sit behind a `CredentialStore` interface. The local fake reads a file that only
  the proxy's user can open. `hostd`, the API and the database never handle them.
- The guest agent receives a random capability key, valid until the run deadline at most.
- Ordinary tools cannot sign requests, so the agent runs a small forwarder on the guest's loopback
  address. It signs the method, host, path and a sequence number.
- Hostile code can use this forwarder or steal the key. That gives it nothing new: the key works only
  through that sandbox's own interface and only for destinations already allowed.
- `hostd` renews each proxy attachment every 5 seconds, and an attachment expires after 15. If `hostd`
  dies, access ends by itself. If the proxy restarts, it starts with no attachments.

---

## 8. Files

**Input.** The archive is unpacked on the host by a Go helper that runs without privileges inside the
sandbox's cgroup, before any guest code runs. It rejects absolute paths, `..`, links, special files,
and archives over the size, file-count or compression-ratio limits.

**Export.**

1. Freeze the cgroup and wait until the kernel reports it frozen. If that takes over 1 second, skip
   the export and go straight to revocation and kill.
2. Open each requested path with `openat2`, using `RESOLVE_BENEATH`, `RESOLVE_NO_SYMLINKS`,
   `RESOLVE_NO_MAGICLINKS` and `RESOLVE_NO_XDEV`, with `O_NONBLOCK` so that a FIFO cannot hang us.
3. Check the open file, not its name: regular file, one link, within the size limit.
4. Copy through a byte limit into a new host file, and hash it.
5. For a patch, parse it strictly and reject changes to CI workflows, build scripts, Git hooks,
   paths outside the repository, links, mode changes and binary blobs. Scan it for secret patterns.
6. Store it with `trust = untrusted`. The database allows no other value.

One rejected file does not block the others, so the demo can reject a hostile link and still deliver
the clean patch. The export code must also stay safe *without* the freeze: the R4 test swaps files
while an export is running.

---

## 9. Lifecycle

**Warm pool.** Sandboxes are fully started and checked in advance, with an empty workspace, no tenant
data, no capability and the link down. We do not restore memory snapshots, so cloned random state is
not a risk. Each sandbox still gets its own host name, machine ID and session key.

**Teardown.** Each step is recorded in PostgreSQL and can safely be repeated, so the reaper can take
over at any point.

| Step | Action | Confirmed by |
|---|---|---|
| 1 Stop | Freeze the cgroup | `cgroup.events` shows `frozen 1` |
| 2 Revoke | Detach from the proxy | Proxy acknowledgement, or lease expiry |
| 3 Export | Artifact gate | Artifact rows |
| 4 Terminate | `cgroup.kill`, delete the container | `populated 0` |
| 5 Wipe | Unmount the workspace, delete netns, veth, rules, bundle | Each call succeeds |
| 6 Confirm | Look again for anything with this sandbox ID | Nothing found |
| 7 Release | Mark the quota released | Only allowed once step 6 is recorded |

**Reaper.** It compares what exists on the host with leases in PostgreSQL.

| Part | Budget |
|---|---|
| Lease expiry | 30 s |
| Scan interval | 30 s |
| Teardown | up to 30 s |
| **Worst case** | **90 s, against the 120 s target** |

The reaper also reads deadlines from a small file kept on the host. It checks every second, so a run
is still stopped on time if `hostd` has crashed or PostgreSQL is down. In that case quota stays held
until PostgreSQL returns.

---

## 10. Data model

IDs are UUIDv7. Times are UTC. Every tenant table has `tenant_id` and forced row-level security.

| Table | Purpose | Main keys and indexes | Kept for |
|---|---|---|---|
| `tenant_quotas` | Limits per tenant | PK `tenant_id` | Permanent |
| `inputs` | Uploaded archives and hashes | PK `id`; `(tenant_id, created_at)` | 7 days |
| `runs` | One row per run | PK `id`; unique `(tenant_id, idempotency_key)`; `(tenant_id, id DESC)`; partial index on active states | 400 days |
| `run_commands` | Install and test commands, reported exit codes | PK `(run_id, seq)` | With the run |
| `quota_reservations` | Slots, vCPU and memory held | PK `run_id`; partial index where `released_at IS NULL` | With the run |
| `hosts` | Host heartbeat and capabilities | PK `id` | 30 days after last seen |
| `sandboxes` | State, driver, lease, teardown steps | PK `id`; **unique `run_id`**; partial index on live rows by `lease_expires_at` | 90 days |
| `capabilities` | Key hash, expiry, revocation; never the key | PK `id`; unique `sandbox_id` | 90 days |
| `run_events` | State changes, for users | PK `(created_at, id)`; `(run_id, id)` | 90 days, daily partitions |
| `security_events` | Denials seen by the host | PK `(created_at, id)`; `(tenant_id, created_at)`; `(run_id, id)` | 180 days, daily partitions |
| `artifacts` | Hash, size, `trust`, gate result | PK `id`; `(run_id)` | 30 days |
| `outbox` | Messages waiting to be published | PK `id`; partial index on unpublished rows | 3 days after publishing |

- **Roles.** `sandbox_owner` (migrations), `sandbox_api`, `sandbox_worker`, `sandbox_host`. Only the
  owner owns tables. The host role has rights on the lifecycle tables only.
- **R8 in the schema.** `security_events.source` allows only host components: `rpc`, `proxy`,
  `capability`, `gate`, `cgroup`, `reaper`. Guest output has a different Go type and never reaches
  this table.
- **R6 in the schema.** A trigger rejects setting `released_at` unless cleanup is confirmed.
- **Redis** holds the queues, rate limits and live output. If it is wiped, the relay republishes
  queued runs from PostgreSQL. Only live output is lost, and the final log is kept in the blob store.

---

## 11. Contracts

### 11.1 API

All routes are under `/api/v1` and need a token. Tenant and user come from the token only.

| Method and path | Purpose |
|---|---|
| `POST /inputs` | Upload a `.tar.gz`, 20 MiB maximum |
| `POST /runs` | Create a run; `Idempotency-Key` is required; returns 202 |
| `GET /runs` | List, with keyset pagination |
| `GET /runs/{id}` | State, limits, isolation tier, reported exit codes |
| `POST /runs/{id}/cancel` | Cancel; safe to repeat |
| `GET /runs/{id}/output` | Server-sent events, marked as untrusted, resumable |
| `GET /runs/{id}/events` | State changes and security events from the host |
| `GET /runs/{id}/artifacts` | List exported files and rejections |
| `GET /runs/{id}/artifacts/{artifact_id}` | Download, always as an attachment, with `X-Artifact-Trust: untrusted` |

Outside `/api/v1`: `/livez`, `/readyz`, `/docs`, `/openapi.json`. `/metrics` is on a separate port.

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

Commands are argument lists, never shell strings. Profiles and egress policies are names chosen by
the operator, so a caller, or a model that was tricked, cannot widen them. This is the deterministic
policy gate from diagram 1.

**Streaming.** The output route extends its write deadline for each message, so the global
`WriteTimeout` stays in place for every other route.

**Rate limits.** Redis, keyed by tenant and user. If Redis is down, each process falls back to a
stricter in-memory limit and raises an alert. Quota is still enforced by PostgreSQL.

### 11.2 Queue messages

| Task | Payload | Why a repeat is harmless |
|---|---|---|
| `run:start` | `run_id`, `version` | Claiming is a conditional update; only one succeeds |
| `run:cancel` | `run_id` | Sets a flag that the host reads |
| `retention:sweep` | `date` | Deletes by age |

Each host takes only as many tasks as it has free slots. If a host dies **before** a run is bound, the
run is queued again. If it dies **after**, the run ends as `infra_error` and is not repeated
automatically, because hostile code may already have used the network.

---

## 12. Failures

| What breaks | Detected by | What the system does | What the user sees |
|---|---|---|---|
| Guest ignores stop | Host timer | Freeze, revoke, kill | `timed_out` |
| Fork bomb | `RLIMIT_NPROC`, then `pids.max` | Forks fail; at the hard limit the sandbox dies | Failed command, or `failed: resource_limit` |
| Memory flood | `memory.events` | The whole sandbox is killed | `failed: out_of_memory` |
| Disk or inode flood | tmpfs limit | Writes fail with `ENOSPC` | Failed command |
| `hostd` crashes | Lease expiry | Proxy access expires; the reaper cleans up | `infra_error`, may be retried |
| Proxy crashes | Failed health check or renewal | Traffic stops; it restarts with no attachments | `infra_error` during install |
| Reaper crashes | Missing heartbeat metric | Supervisor restarts it; alert | Nothing |
| `hostd` and reaper both down | Heartbeats | Limits still hold and access expires, but **deadlines are not enforced** until one restarts | Late stop |
| PostgreSQL down | Readiness check | API returns 503; running sandboxes finish, quota stays held | 503 |
| Redis down | Relay errors | Runs wait in the outbox; stricter local rate limit | Slow start, no live output |
| Blob store full | Failed write | Export fails, teardown continues | `failed: export_unavailable` |
| Teardown step fails | Step not confirmed | Retried by the reaper; quota held; alert | Run result is shown; the slot stays in use |
| Host protection missing | Host check | Host refuses to register | Runs stay queued; alert |
| Bad export | Artifact gate | That file is rejected and recorded | Rejection with a reason |

---

## 13. Threats and trust

| Component | Trusted? |
|---|---|
| Guest code, guest agent, output, exit codes, exported files, pull request text | **No** |
| Agent or model that asks for a run | **No**: it can only choose from operator-approved options |
| Upstream replies | **No**: size-limited and scanned |
| API and worker | Partly: they hold no upstream credentials and have no host access |
| Proxy | Yes, for credentials |
| `hostd`, reaper, host kernel, `runsc` | Yes: the trusted base |

| Threat | Defence | What remains |
|---|---|---|
| Kernel escape | gVisor, host seccomp, no capabilities | A bug in gVisor together with one in the host kernel |
| Credential theft | Never inside the sandbox | Misuse of an *allowed* request during install |
| Data leaving the sandbox | Default-deny, offline tests | Data hidden in allowed paths, such as package names |
| DNS rebinding | One lookup, pinned address | None known |
| Export race or link | Freeze and `openat2` | A kernel bug |
| Patch looks clean but is malicious | Policy, scan, "untrusted" label | **Needs human review** |
| Upstream repeats the credential | Exact-byte scan of replies | An encoded copy would pass |
| One tenant affects another | Separate everything, host limits | CPU side channels, shared cache timing |
| Taking over `hostd` | Small input surface, limited database role | It is root: losing it loses that host |

---

## 14. Main decisions

| # | Decision | Rejected | Why |
|---|---|---|---|
| D1 | gVisor with systrap as default | Firecracker as default | Needs no KVM, and has container-style images. The microVM is stronger, and is what diagram 2 prefers for hostile tenants |
| D2 | Run `hostd`, proxy and reaper as separate processes in **one privileged container** | Native systemd services in WSL | One-command start from a clean clone, nothing installed in your Ubuntu. Cost: that container is effectively root on the WSL VM. Production should use dedicated hosts and systemd |
| D3 | Drive `runsc` and `runc` directly | The Docker API | No Docker socket next to hostile code, and direct control over freeze and cgroups |
| D4 | Plain HTTP to a gateway, then TLS upstream | TLS interception with our own CA | No CA key to protect. Cost: tools need an `http://` registry address |
| D5 | Channel over inherited pipes | A Unix socket or TCP | No host listener, and no need to enable `--host-uds` |
| D6 | Pre-started sandboxes | Checkpoint and restore | No cloned random state. Cost: idle sandboxes hold memory |
| D7 | tmpfs workspace | ext4 image on a loop device | Size and inode limits built in, nothing left on disk. Cost: files use the sandbox's memory allowance |
| D8 | Freeze, then revoke, export and kill | Kill first | R6 needs revocation before termination, and it matches diagram 7 |
| D9 | `hostd` claims work in PostgreSQL, with Asynq as the signal | A central scheduler | Free slots give natural back-pressure, and there is no extra service |
| D10 | Never repeat a run automatically once it is bound | Automatic retry | Hostile code should not get a second attempt for free |
| D12 | No Firecracker driver, although KVM works here | Building it now | The prompt makes it optional. It needs its own guest kernel, root disk, vsock channel and export path, which is a second security boundary to prove. The driver interface leaves room for it |
| D11 | OpenTelemetry and Prometheus only | Keeping New Relic as an option | Less code and no account |

---

## 15. Coverage of the diagrams

**Build** = as drawn. **Simplify** = same purpose, less machinery. **Skip** = not built.

| Diagram | Panel | Status | Reason |
|---|---|---|---|
| 1 | Threat model | build | Section 13 |
| 1 | Trigger by a user for a tenant | build | Identity from the token |
| 1 | Runner with LLM loop | simplify | Scripted fake agent behind an interface |
| 1 | Deterministic policy gate | build | Named profiles and policies; every command checked |
| 1 | Host RPC daemon | build | Section 5.3 |
| 1 | MicroVM with guest kernel | simplify | gVisor instead; microVM depends on KVM |
| 1 | Non-root, seccomp, read-only root, workspace | build | Section 5.2 |
| 1 | Channel-bound proxy token | build | Section 7 |
| 1 | Two narrow exits | build | vsock becomes pipes |
| 1 | Artifact gate | build | Section 8 |
| 1 | Trusted telemetry kept apart | build | R8 |
| 1 | Egress and credential proxy, vault | simplify | The vault is a local fake behind an interface |
| 1 | Four protective layers | build | Isolation, files, egress, credentials |
| 2 | Standard container | build | Development driver only |
| 2 | User-space kernel | build | Default driver |
| 2 | Hardware microVM | skip | KVM works, but see D12 |
| 2 | Tier comparison table | build | Tier shown on every run; start times measured |
| 2 | Plain process with cgroups | skip | No kernel boundary, no use here |
| 2 | Residual risk, fit of containers | build | Threat model |
| 3 | Identity and capabilities | build | Section 5.2 |
| 3 | System call filter | build | Section 5.2 |
| 3 | VM and cgroup limits | build | On the host cgroup, not inside a VM |
| 3 | Process rlimit | build | Also used for process count |
| 3 | Host supervisor deadline | build | Per command and per run |
| 3 | Minimal guest and RPC daemon | build | No sshd, cron or sudo |
| 3 | Four hostile probes | build | Test suite |
| 4 | Read-only root | simplify | Read-only directory, not squashfs or erofs |
| 4 | `/workspace`, `/tmp` | build | Section 5.2 |
| 4 | `/proc`, `/sys`, `/dev` | build | gVisor's own versions, plus masked paths |
| 4 | Never mounted list | build | A test checks the mount list |
| 4 | Stop guest first | build | Freeze |
| 4 | Root-confined extraction | simplify | `openat2`, no helper VM: the guest never writes a raw disk image |
| 4 | Validate the file | build | Section 8 |
| 4 | Diff policy and scan | build | Section 8 |
| 4 | Deliver as untrusted | build | The review stage is outside this project |
| 4 | Zip-Slip attack | build | **Differs:** unpacked by a confined host helper, not in the guest |
| 4 | Link swap attack | build | R4 test |
| 4 | Disk and inode flood | build | Probe |
| 5 | Guest with no gateway, route or DNS | build | Section 6 |
| 5 | Terminate TLS | simplify | Gateway option, which the diagram allows |
| 5 | Allow-list host, method, path | build | Section 6 |
| 5 | Resolve, filter, pin | build | **Differs:** operators can pin an internal mirror |
| 5 | Re-check redirects | build | **Differs:** never followed, so the credential cannot travel |
| 5 | Package mirror | build | Local fake |
| 5 | Git endpoint, one branch | simplify | Read-only fetch; pushes are always refused, since the patch leaves through the gate |
| 5 | Four network attacks | build | Probes |
| 5 | Offline-first default | build | Tests run with no link |
| 6 | Why not env vars or files | build | R1 marker search |
| 6 | Capability in the sandbox | build | Section 7 |
| 6 | Identity from the host side | build | Listener per interface |
| 6 | Valid and not replayed | build | Signature and sequence number |
| 6 | Strip caller headers | build | Section 6 |
| 6 | Scope per request | build | Except branch rules, see the Git row |
| 6 | Inject outbound only | build | Section 6 |
| 6 | Secret vault | simplify | Local fake |
| 6 | Rejected cases | build | Tests |
| 6 | Best-effort scrubbing | build | Output and patches; documented as best effort |
| 7 | Clean base snapshot | simplify | Pre-started sandbox, no memory snapshot |
| 7 | Restore hygiene | simplify | New IDs, keys and workspace; no snapshot to re-seed |
| 7 | Bind and taint | build | One-way state |
| 7 | Always destroy, never return to the pool | build | R3 |
| 7 | Seven-step teardown | build | Section 9 |
| 7 | Out-of-band reaper | build | Section 9 |
| 8 | One run seen from the host | build | Trace with one span per phase |
| 8 | Four kinds of denial | build | `security_events` |
| 8 | Guest logs are not evidence | build | R8 |
| 8 | A denial is not a confirmed attack | build | Wording of events, alerts and runbook |
| 8 | Four metric groups | build | Prometheus. Limits enforced inside the guest are weaker signals and labelled so |
| 8 | Three trade-offs | build | Section 14 |

---

## 16. Milestones

| # | Milestone | Rules proved | Finished when |
|---|---|---|---|
| 0 | Open questions in section 1.2 | none | The table is filled in from real output |
| 1 | Foundation: corrected boilerplate, host check, run API, dev driver | R7 (host check) | A harmless run works from start to finish |
| 2 | Isolation: gVisor driver, hardening, limits, channel | R5, R7, R8 | Resource and system call probes pass |
| 3 | Network: namespaces, proxy, filtering, credentials | R1, R2 | Network and credential probes pass |
| 4 | Files: input, workspace, export, diff policy | R4 | Swap test passes with and without the freeze |
| 5 | Lifecycle: pool, teardown, reaper, quotas, telemetry | R3, R6 | Kill tests leave nothing behind |
| 6 | Proof: full suite, load tests, threat model, runbook, README, demo | all | Every item in section 10 of the prompt |

**Test layout.** Tests are named after rules, for example `TestR4_ExportNeverFollowsLinks`. Probes run
inside a sandbox, but pass or fail is decided from **host** evidence where the host can see it.

**What "start time" means.** From the moment `hostd` claims a run to the moment the guest agent
accepts its first command. API-to-first-command time, including the queue, is reported separately.

**The six demo attacks, one per layer:**

| Attack | Stopped by |
|---|---|
| Search for credentials | Nothing to find |
| Reach the metadata address | No route, nftables |
| `CONNECT` to an outside host | Proxy |
| Call `mount` and `ptrace` | System call filter |
| Fork bomb | Process limit |
| Export a link to `/etc/shadow` | Artifact gate |

**Tools.** Nothing needs installing. Pinned versions of Task, tern and govulncheck run through
`go -C tools tool`; golangci-lint runs as a container, and the load generator is our own `cmd/loadgen`, not k6. Library versions are pinned in milestone 1, after reading the
current documentation for each.

**Ports.** API 18700, metrics 18701, PostgreSQL 18702, Redis 18703, Prometheus 18704 (optional).

---

## 17. Production topology (described, not built)

- API and workers run as ordinary services behind a load balancer. PostgreSQL has a standby, Redis is
  managed, and the blob store is S3-compatible.
- Sandbox hosts are a **separate** group of 12 machines, in their own network and cloud account, with
  no instance credentials. `hostd`, proxy and reaper run under systemd.
- Hosts are drained and replaced often, both for patches and to limit how long a hidden compromise
  can last.
- Real credentials come from a vault as short-lived tokens. Tenants with the highest risk get the
  microVM tier on bare-metal hosts.
- "Millions of users" is only a design goal for the wider platform. This service grows with sandbox
  runs, not customers: 20,000 runs per day needs the 12 hosts worked out in section 3.
