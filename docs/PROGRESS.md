# Progress

Last updated: 2026-12-29. All six milestones are built, and the load and failure tests have run.

| Done when (PROMPT section 10) | State |
|---|---|
| `docker compose up` plus one command | Done from a fresh clone with empty volumes. Docker's layer cache was warm, so a first start takes longer than the 14 s seen here |
| Every rule has a passing test | Yes, see below |
| Failure tests | Passed on the final build: driver tests for both drivers, 10 kill cases, frozen `hostd`, missing firewall |
| Load tests | Done, see `docs/RESULTS.md` |
| OpenAPI matches the routes | `TestOpenAPIMatchesTheRoutes` |
| CI | `.github/workflows/ci.yml` is written; it has **never run**, because nothing is pushed |
| Runbook, alerts, threat model, README | Written. Prometheus scrapes all five targets; the alert rules load, and `deploy/alerts_test.yml` tests two of the ten |
| Demo with six attacks | All checks pass, also from the fresh clone |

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

## Boilerplate problems with a regression test

| Problem in the design (section 1.4) | Test |
|---|---|
| Panics while reading a bad request (also 13) | `TestBindErrorsNeverPanic`, `TestUnknownValidationErrorIsBadRequest` |
| 14 Database password in the DSN | `TestDSNIsAValidURL` |
| 15 Request ID from the client | `TestHealthAndRequestID` |
| 17 `/status` shows database errors | `TestHealthAndRequestID` |
| 19 Table owner bypasses row-level security | `TestRowLevelSecurityWithoutATenantFilter` |
| Pool settings, shutdown, write timeout and streams | `TestPoolConfigAppliesEverySetting`, `TestShutdownLetsRequestsFinish`, `TestStreamOutlivesTheWriteTimeout` |

Problems 16, 18, 20 and 21 are fixed but have no test of their own.

## Last check results

| Check | Result | On the final code? |
|---|---|---|
| gofmt, go vet (Windows and Linux, all build tags) | Clean | Yes |
| Unit tests | Pass | Yes |
| Integration tests with PostgreSQL 17 and Redis 8 | Pass | Yes |
| Driver tests, both drivers | Pass, 18 each | Yes |
| End-to-end and kill tests | Pass | Yes |
| Alert rules (`promtool test rules`) | Pass | Yes |
| govulncheck | No known vulnerability | Yes |
| golangci-lint 2.16.0 | 0 issues | **No** |
| Race detector: unit tests, and end-to-end runs on a race-built host | No race | **No** |

Lint and the race detector last ran before two later fixes: the unpack helper (`hostops`, `hostd`) and the alert counters
(`telemetry`). They were not repeated because drive C: had less than 1 GB left. To close this, free at least 5 GB and run
`go -C tools tool task lint` and `go -C tools tool task test:race`.

## Bugs that the tests found late

- The unpack helper was killed when an unrelated thread of `hostd` ended (1 of 160 runs). Found by the load test.
- `WarmPoolEmpty` was always on, and `TeardownFailing` missed the first failure of each step. Found when the rules were first loaded.
