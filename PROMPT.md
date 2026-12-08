# Build prompt: Agent Sandboxing

You are the lead engineer for this project. Build a production-grade Go service in this folder, from design through to a tested, load-tested and documented system. I will use it as a portfolio project and later as one component of a larger food-delivery platform, so correctness and honest evidence matter more than the number of features.

## 1. What we are building

A service that runs untrusted code for AI agents. It assumes that the code is hostile and that text read by the agent may be hostile too. Code gets a disposable environment with strict limits, one controlled network path and no real credentials, and only checked files come out.

**First use case: building and testing an untrusted pull request** for an internal repository. The install script tries to read credentials, reach the cloud metadata address, escape its directory and exhaust resources. This is a defensive project: the hostile samples run only inside this project's own sandboxes, against local targets.

**Where it fits:** the larger system is a big food-delivery platform (customers, restaurants, delivery partners, internal teams). This project must run and be useful on its own. Other parts of it do not exist yet: put each one behind a small Go interface with a local fake. Do not use any real company's name or branding in code, data or docs.

## 2. Read these first

1. **The architecture diagrams** in `docs/architecture/` (8 images). They are the main specification. Read every image. If small text is unclear, crop and enlarge that area in a temporary directory. Do not guess.
2. **The boilerplate:** https://github.com/sriniously/go-boilerplate (reviewed at commit `ff3656a`). Clone it to a temporary directory outside this project and read all of `apps/backend`.

What each diagram covers:
- `1.jpg`: overview: control plane, sandbox, brokers and the four protective layers
- `2.jpg`: isolation tiers: container, user-space kernel and microVM
- `3.jpg`: hardening inside the sandbox, and who enforces each limit
- `4.jpg`: filesystem boundaries and safe export
- `5.jpg`: default-deny network and the inspecting proxy
- `6.jpg`: keeping real credentials out of the sandbox
- `7.jpg`: clean start, tainting and ordered teardown
- `8.jpg`: denial telemetry, metrics and trade-offs

The diagrams are vendor-neutral, and their numbers are illustrations. When a diagram conflicts with this prompt, follow this prompt and record the difference in the design document.

## 3. Scale targets

These are my planning assumptions, not published figures from any company. Design for them, and correct me if the arithmetic is wrong.

- 20,000 sandbox runs/day, with a peak of 100 starts/minute.
- 300 sandboxes running at once across a cluster, each with 2 vCPU and 4 GB. State how many hosts this needs.
- Start time: p95 under 500 ms from a warm pool and under 5 seconds cold, to be confirmed by measurement for each isolation tier.
- A run is stopped within 5 seconds of its deadline, whatever the guest does.
- Orphaned sandboxes are removed within 2 minutes.

**Two kinds of numbers, never mixed:**
- **Design target:** what the architecture should reach on a real cluster, supported by capacity arithmetic in the design document.
- **Measured result:** what a load test on this laptop actually produced, with hardware, dataset, command and duration.

Never present a design target or an extrapolation as a measurement. "Handles millions of users" may only appear as a design goal with the arithmetic beside it.

## 4. Scope

**Build these:**
- A control API: create a run, stream output, cancel, and fetch exported files.
- A sandbox driver interface with a **gVisor** driver as the default secure option, and a hardened container driver for development that is clearly labelled as unsuitable for hostile code. Add a Firecracker or Kata driver only if KVM works in my WSL2; check first.
- Hardening: non-root user, no added privileges, all capabilities dropped, seccomp, read-only root, bounded scratch space, and limits on CPU, memory, processes, files and time.
- A narrow, authenticated command channel between host and guest, with strict schemas and size limits.
- An egress proxy with an allow-list of host, method and path, its own DNS resolution, blocked private and metadata addresses, pinned IPs and redirect checks.
- Credential injection at the proxy, using a short-lived capability that is bound to the sandbox's network identity.
- Safe export after the guest stops: path confinement, no links or special files, size limits, a policy check on the diff, and an "untrusted" label.
- A lifecycle with a warm pool of clean templates, single use, the seven-step teardown, and a separate cleanup process.

**Do not build these:**
- Writing your own container runtime, hypervisor or kernel-level filter.
- GPU, browser and Windows sandboxes.
- New exploits for kernels or runtimes. Test the documented boundary with known, harmless probes.
- A frontend. Use the API, the OpenAPI page and a scripted demo.
- Kubernetes clusters, Terraform or multi-region deployment. Describe the production topology in the design document.

## 5. Rules that must always hold

Each rule needs at least one automated test that fails if the rule is broken. Name the test after the rule ID.

- **R1.** No real credential ever exists inside the sandbox: not in its environment, files, memory, command line or proxy replies.
- **R2.** The guest cannot reach any address except through the proxy, including by DNS, IPv6, redirects and DNS rebinding.
- **R3.** A sandbox used by one run is never reused by another.
- **R4.** An exported file can never be a link or escape the export directory, even if the guest changes files during export.
- **R5.** Every limit is enforced from outside the guest, or by a kernel that the guest does not control.
- **R6.** The capability is revoked before or together with termination, and quota is released only after cleanup is confirmed.
- **R7.** If a required protection is unavailable on the host, the sandbox refuses to start.
- **R8.** Guest output is never treated as evidence of what happened; security events come from the host.

## 6. Technical foundation

**Follow the boilerplate's structure and style:** `cmd/`, `internal/{config,database,errs,handler,middleware,model,repository,router,server,service,sqlerr,validation,lib,testing}`, Echo, pgx with hand-written SQL, tern migrations, koanf, zerolog, Asynq, testify and Testcontainers. Handlers stay thin, services hold the business rules, repositories hold the SQL. Bring over the backend only, in `apps/backend`. Rename the module, binary, service name and environment prefix (`SANDBOX_`). Leave out email code unless the project needs it, and keep the MIT licence notice.

**Fix these problems in the boilerplate first.** I found them by reading the code at the commit above. Check each one, fix it, and add a regression test where one makes sense:
1. `handler.Handle` receives one `req` pointer when the route is registered and binds every request into it. Concurrent requests race, and omitted fields can keep a previous user's values. Allocate a new request object for each request, and prove it with a parallel test.
2. `MaxOpenConns`, `MaxIdleConns`, `ConnMaxLifetime` and `ConnMaxIdleTime` are read from config but never applied to `pgxpool`.
3. `main.go` handles only `os.Interrupt`. Handle SIGTERM too, or containers will be killed without draining.
4. `Shutdown` closes the database before it stops the job workers. Stop taking work, drain it, then close the stores.
5. `server.New` always starts the Asynq worker, so API and workers cannot scale separately. Create separate commands or modes for the API, each worker type and migrations.
6. The rate limiter is in memory, per process, at 20 requests/s per IP. Replace it with a Redis limiter keyed by tenant and user, and decide what happens when Redis is down.
7. `.env.sample` sets the Redis address to `redis://localhost:6379`, but the code passes it to `redis.Options.Addr`, which expects `host:port`.
8. Migrations run on application start in every non-local environment. Make them a separate step.
9. `/status` mixes liveness with readiness. Split them, so a slow database does not restart healthy processes.
10. `BindAndValidate` splits the bind error text and indexes into it, which can panic. Use typed errors.
11. The 30-second `WriteTimeout` cuts off long streaming responses. Handle this wherever you stream.
12. New Relic is the only telemetry. Use OpenTelemetry traces and Prometheus metrics as the default, with no paid account required.

**Defaults, unless the design document gives a better reason:**
- PostgreSQL is the source of truth. Redis holds only data that can be lost and rebuilt.
- Asynq delivers at least once, and enqueueing is not part of a database transaction. Use a transactional outbox when a state change must trigger work, and make every handler idempotent.
- Authentication sits behind an interface: Clerk as in the boilerplate, plus a local issuer for development and tests. The local issuer must refuse to start in production.
- `tenant_id` and `user_id` come from the verified identity, never from the request body. Every query is scoped by tenant, with PostgreSQL row-level security as a second barrier.
- Every table that grows gets an index plan, a retention rule and, where justified, partitioning. Lists use keyset pagination.
- Every network call has a timeout, and every queue, pool, retry and payload has a limit.
- Pass `context.Context` everywhere. Inject the clock, ID generator and randomness so failures can be tested without sleeping.
- Money is stored as integer paise. Times are stored in UTC.
- Logs are structured and carry `trace_id`, `tenant_id` and the main entity ID. Never log secrets, tokens, raw prompts or personal data.

**LLM access:** this project does not need a real model. Where an agent appears, use a scripted, deterministic fake behind an interface.

**Do not trust memory for library APIs.** Look up current documentation (Context7 if it is available, otherwise the official docs), use current stable versions and pin them. Upgrade boilerplate dependencies that have known vulnerabilities.

## 7. My environment

- Windows 11, 16 logical CPUs, about 16 GB RAM. Docker Desktop is installed but may not be running. WSL2 has Ubuntu 24.04.
- Go, Task, tern and k6 were not on my PATH when I last checked. Check again. If something is missing, give me the exact install command and wait for my approval before installing it.
- Keep the whole Docker Compose stack under about 4 GB of memory by setting container limits.
- I may work on several of these projects on the same machine. Use the Compose project name `agent-sandboxing`, and host ports from 18700 to 18799 only. Stop only the containers and processes that you started.
- Everything must run locally with no cloud account.
- This project depends on Linux. Develop and test the sandbox parts in WSL2 Ubuntu, and check first which kernel features, runtimes and nested virtualisation are available there. Tell me what works before you choose the drivers. Use build tags so that the control API still compiles on Windows.

## 8. How to work

**Phase 0: Check.** Verify the tools, read the diagrams and read the boilerplate. If `git rev-parse --show-toplevel` is not this folder, run `git init` here so that the project has its own repository. Never stage files from outside this folder. Add `docs/architecture/*.jpg` to `.gitignore`: those images are the work of Akshay Shinde (@ConsciousRide), so credit the source in the README and draw your own diagrams in Mermaid.

**Phase 1: Design, then stop.** Write `docs/DESIGN.md` containing:
- requirements, non-goals and the capacity arithmetic
- a component diagram and a sequence diagram for the main flow, in Mermaid
- the data model with keys, indexes and retention
- the API and event contracts
- a table of failures: what breaks, how it is detected, what the system does, what the user sees
- the trust boundaries and main threats
- a coverage table: every panel of every diagram marked **build**, **simplify** or **skip**, with a reason
- the main decisions, each with the alternative you rejected
- the milestone plan

Also write a short `CLAUDE.md` with the commands, the layout, the rules from section 5 and the conventions from section 6, so later sessions keep to them. Then give me a summary with your three riskiest decisions and any real questions, and **wait for my approval**. This prompt already settles the requirements, so do not run a long question-and-answer round first.

**Phase 2 onward: Build in the milestones below.** After I approve the design, continue through the milestones without stopping to ask whether to go on. For each one: write the tests for its rules, implement it, run the full checks, commit locally with a clear message, and update `docs/PROGRESS.md`. Ask me only when a decision is mine to make, costs money, or changes the approved scope. Do not push to a remote.

1. **Foundation:** corrected boilerplate, host capability check, run API, driver interface and development driver.
2. **Isolation:** gVisor driver, hardening and external limits.
3. **Network:** isolated network, proxy, address filtering and credential injection.
4. **Files:** safe input, bounded workspace, confined export and diff policy.
5. **Lifecycle:** warm pool, single use, teardown, cleanup process, quotas and telemetry.
6. **Proof:** security tests, load tests, threat model with remaining risks, runbook, README and demo.

**Checks for every milestone:** `gofmt`, `go vet`, `golangci-lint`, `go build ./...`, unit tests, integration tests against real PostgreSQL and Redis through Testcontainers, the race detector (run it in a Linux container or WSL if cgo is a problem on Windows), and `govulncheck`. Run independent checks in parallel.

If a test fails, find the cause. Never delete, skip or weaken a test, or add a sleep, to make it pass. If you cannot finish something, say so in `docs/PROGRESS.md`; do not leave a stub that looks finished.

## 9. Proof that it works

**Failure tests** (automated, run with one command):
- An automated suite of harmless probes, one for each protection: metadata address, private ranges, DNS, CONNECT, redirects, links, path traversal, fork bomb, memory, disk, inode and file-descriptor exhaustion, and forbidden system calls.
- Kill the control process, the proxy and the host service at each lifecycle stage, and show that cleanup leaves nothing behind.
- A guest that ignores termination.
- A search of the guest's environment, files and process list for seeded credential markers.
- Two tenants running side by side, with attempts to detect or affect each other.

**Load tests** (k6 or a Go load generator, scripts committed):
- Start time p50/p95/p99, cold and warm, for each driver.
- The highest number of concurrent small sandboxes on this machine before start time or stability degrades.
- A sustained start rate for 10 minutes, with zero orphans at the end.

Use the fake providers for load tests so they cost nothing. If a local target is missed, report the real number, profile the bottleneck, fix what is reasonable and explain the rest.

## 10. Done means

- [ ] `docker compose up` plus one documented command gives a working system from a clean clone.
- [ ] Every rule in section 5 has a passing test, listed by ID in `docs/PROGRESS.md`.
- [ ] The failure and load tests have been run, with real output saved in `docs/RESULTS.md`.
- [ ] The OpenAPI page matches the routes, and a test checks this.
- [ ] CI configuration runs the checks from section 8.
- [ ] `docs/RUNBOOK.md` covers the main alerts, how to diagnose them and how to recover.
- [ ] The README has the problem, a diagram, a quick start, the main design decisions, measured results and known limits.
- [ ] One script runs this demo: run a pull request whose install script attempts six attacks: each is blocked by a different layer, the tests still complete, a clean patch is exported as untrusted, and the sandbox is destroyed.

Finish with a short report: what works, the measured numbers, what is simplified compared with the diagrams, and what you would do next for real production use.

Start with Phase 0 now.
