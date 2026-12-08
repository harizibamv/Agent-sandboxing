# Progress

Last updated: 2026-12-29. **The project is not finished.** No milestone is complete, because no run has gone from the API to
a result yet.

## State

| Part | State |
|---|---|
| Config, auth, policy, blob store, RPC format, proxy, artifact gate | Written; unit tests pass |
| Guest agent, host operations, gVisor and runc-dev drivers | Written; privileged tests pass for both drivers (`deploy/test-host.sh`) |
| Migration `001_schema.sql` | Applies cleanly to PostgreSQL 17 |
| Repositories, API handlers, router | Written; **never run against a database, no tests** |
| Run manager, warm pool, recorder, reaper (`internal/hostd`) | Written; **only compiled and vetted** |
| Supervisor, worker, `cmd/sandbox`, `cmd/fake-mirror` | Written; **only compiled and vetted** |
| Policy file, service images, Compose, Taskfile, golangci config, CI | Not written |
| Load tests, RESULTS, threat model, RUNBOOK, README, demo | Not written |

## Rules and tests

"Part" means that a test passes for one layer, but the whole path is not tested.

| Rule | Passing tests | State |
|---|---|---|
| R1 | `TestR1_SeededMarkersAreNotInTheSandbox`, `TestR1_CredentialNeverReachesTheGuest`, `TestR1_CompressedReplyIsRefused` | Part |
| R2 | `TestR2_NoPathExceptTheProxy`, `TestR2_LinkIsDownUntilBound`, and the `TestR2_` tests in `internal/proxy` | Part |
| R3 | `TestR3_NeighboursCannotSeeEachOther` shows separation only; reuse is refused by a trigger that has no test | Part |
| R4 | `TestR4_ExportFromALiveSandbox`, and the `TestR4_` tests in `internal/gate` | Part |
| R5 | The `TestR5_` tests in `internal/hostops`; the run timers have no test | Part |
| R6 | `TestR6_TeardownOrderAndNothingLeft`, `TestR6_DestroyHandlesPartialCreation`, `TestR6_DetachEndsAccessAtOnce`; the quota trigger has no test | Part |
| R7 | `TestR7_HostCheckPasses`, `TestR7_MissingProtectionStopsTheHost`; refusal by `hostd` has no test | Part |
| R8 | `TestR8_HostRejectsForgedReplayedAndForeignFrames`; the source limit in the schema has no test | Part |

## Checks not run yet

golangci-lint, race detector, govulncheck, Testcontainers integration tests.

## Next steps

1. Policy file, service images and `docker-compose.yml`; then the first complete run.
2. Integration tests for repositories and triggers. Use an owner that is **not** a superuser: the `owner` policy in the
   migration exists so that `quota_release_guard` works for such an owner, and only this test would prove it.
3. API tests, kill tests at each lifecycle stage, two-tenant test, boilerplate regression tests.
4. Lint, race, vulnerability checks, CI.
5. Load tests with real results, then the remaining documents and the demo.

## Notes

- `deploy/test-host.sh` needs the image `agent-sandboxing-host-base:dev`:
  `docker build -t agent-sandboxing-host-base:dev -f deploy/Dockerfile --target host-base .`
- The process limit is 1 per 5 MiB of memory, from 64 to 256. `npm install` with nested scripts is untested at 256 MiB and
  may need more.
- The blob directories need the setgid bit and a group shared by the API, the worker and the host.
