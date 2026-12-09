# Agent Sandboxing

A Go service that runs untrusted code for AI agents. Full spec: `PROMPT.md`. Design: `docs/DESIGN.md`.

**Status:** design approved 2026-12-28; building. Work through the milestones without asking whether
to continue, and keep `docs/PROGRESS.md` current.

## Rules that must always hold

Each rule has at least one test named after it, for example `TestR4_...`.

- **R1** No real credential ever exists inside the sandbox: env, files, memory, command line, replies.
- **R2** The guest reaches nothing except through the proxy (also DNS, IPv6, redirects, rebinding).
- **R3** A sandbox used by one run is never reused.
- **R4** An exported file is never a link and never escapes, even if files change during export.
- **R5** Every limit is enforced outside the guest, or by a kernel the guest does not control.
- **R6** Revoke the capability before or with termination; release quota only after confirmed cleanup.
- **R7** If a required protection is missing, refuse to start. Never fall back to a weaker one.
- **R8** Guest output is never evidence. Security events come from the host only.

## Layout

- `apps/backend/cmd/sandbox`: one binary: `api`, `worker`, `migrate`, `hostd`, `proxy`, `reaper`, `check`
- `apps/backend/cmd/sandbox-guest`: the agent inside the sandbox
- `apps/backend/internal/`: `config database errs handler middleware model repository router server
  service sqlerr validation lib testing`, as in the boilerplate
- Linux-only code uses build tags. `go build ./...` must still pass on Windows.

## Commands

Run tasks with `go -C tools tool task <name>`; `--list` shows them. Main ones: `up`, `demo`, `check`,
`test:unit`, `test:integration`, `test:host`, `test:failure`. Load tests: `bash deploy/load.sh`. `README.md` is generated: edit `benchmark/README.template.md`,
then run `python benchmark/report.py`.

Checks for every milestone: `gofmt`, `go vet`, `golangci-lint`, `go build ./...`, unit tests,
integration tests (Testcontainers), race detector (in Linux), `govulncheck`.

## Conventions

- Thin handlers, business rules in services, hand-written SQL in repositories.
- `tenant_id` and `user_id` come from the verified token only. Scope every query by tenant; row-level
  security is the second barrier.
- PostgreSQL is the source of truth. Redis holds only data that can be rebuilt.
- State change that triggers work: transactional outbox. Every job handler is idempotent.
- Pass `context.Context`. Inject clock, IDs and randomness. No sleeps in tests.
- Every network call has a timeout. Every queue, pool, retry and payload has a limit.
- Keyset pagination. UTC times. Env prefix `SANDBOX_`.
- Never log secrets, tokens, raw prompts or personal data.
- Check current library docs before using an API. Pin versions.
- Never delete, skip or weaken a failing test. Find the cause.
- Never present a target or an estimate as a measurement.

## Environment

- Windows 11 with WSL2 Ubuntu 24.04. Sandbox code runs only on Linux.
- Compose project `agent-sandboxing`, host ports 18700 to 18799, whole stack under 4 GB.
- Stop only containers and processes you started. Ask before installing anything.
- Hostile samples run only inside this project's sandboxes, against local targets.
- Push only to `harizibamv/System_design`, and only when asked. `docs/architecture/*.jpg` is third-party work and stays out of Git.
- Do not use any real food-delivery company's name or branding.
