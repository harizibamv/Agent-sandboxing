# Progress

Last updated: 2026-12-29. Milestones 1 to 5 work from start to finish. Milestone 6 is **not** finished: the load tests have not run.

| Done when (PROMPT section 10) | State |
|---|---|
| `docker compose up` plus one command | Works here; not yet tried from a fresh clone |
| Every rule has a passing test | Yes, see below |
| Failure tests | Passed: driver probes for both drivers, kill tests at each stage |
| Load tests, `docs/RESULTS.md` | **Not run.** `deploy/load.sh` and `cmd/loadgen` are written and have never been executed |
| OpenAPI matches the routes | `TestOpenAPIMatchesTheRoutes` |
| CI | `.github/workflows/ci.yml` is written; it has **never run**, because nothing is pushed |
| Runbook, threat model, README | Written. The Prometheus profile and the alert rules have **not been loaded or tested** |
| Demo with six attacks | All checks passed on 2026-12-29 |

## Tests per rule

| Rule | Tests |
|---|---|
| R1 | `TestR1_SeededMarkersAreNotInTheSandbox`, `TestR1_CredentialNeverReachesTheGuest`, `TestR1_CompressedReplyIsRefused`, e2e `TestR1_no credential in the sandbox or its output` |
| R2 | `TestR2_NoPathExceptTheProxy`, `TestR2_LinkIsDownUntilBound`, `TestR2_` tests in `internal/proxy`, e2e `TestR2_the test command has no network` |
| R3 | `TestR3_ASandboxBelongsToOneRunForEver`, `TestR3_ParallelBindsHaveOneWinner`, `TestR3_NeighboursCannotSeeEachOther`, e2e `TestR3_two tenants side by side` |
| R4 | `TestR4_ExportFromALiveSandbox`, `TestR4_` tests in `internal/gate` (with a link-swap race) |
| R5 | `TestR5_` tests in `internal/hostops`, e2e `TestR5_guest that ignores termination`, `TestR5_ReaperEnforcesTheDeadlineAlone` |
| R6 | `TestR6_TeardownOrderAndNothingLeft`, `TestR6_DestroyHandlesPartialCreation`, `TestR6_QuotaComesBackOnlyAfterConfirmedCleanup`, `TestR6_LostHostEndsTheRunAsInfraError`, `TestR6_DetachEndsAccessAtOnce`, e2e `TestR6_KillEachProcessAtEachStage` |
| R7 | `TestR7_HostCheckPasses`, `TestR7_MissingProtectionStopsTheHost`, e2e `TestR7_HostRefusesToWorkWithoutItsFirewall` |
| R8 | `TestR8_HostRejectsForgedReplayedAndForeignFrames`, `TestR8_SchemaHasNoGuestSourceAndNoTrustedArtifact`, e2e `TestR8_out of memory comes from host evidence` |

## Last check results

| Check | Result |
|---|---|
| gofmt, go vet (Windows and Linux), golangci-lint 2.16.0 | Clean |
| Unit tests; the same with the race detector in Linux | Pass |
| Integration tests with PostgreSQL 17 and Redis 8 | Pass |
| End-to-end run tests on a host built with the race detector | Pass, no race reported |
| Kill tests | Pass, on the build before the lint fixes |
| Driver tests | Pass for both drivers, before the lint fixes |
| govulncheck | No known vulnerability after the upgrade of `golang.org/x/net` |

## Left to do

1. Load tests, then `docs/RESULTS.md` and the results in the README.
2. Driver and kill tests again on the final build.
3. Start the metrics profile and check the alert rules.
4. Quick start from a fresh clone.
