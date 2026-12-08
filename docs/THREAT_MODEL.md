# Threat model

**Attacker:** whoever wrote the code in the sandbox, for example the author of a pull request or of a package. They control every
byte in the guest, and they know this source code. They may also control the text that a model reads before it asks for a run.

**What we protect:** upstream credentials, the host, other tenants, and the people and systems that use exported files.

## Boundaries

| Boundary | What crosses it | Defence |
|---|---|---|
| Guest to kernel | System calls | gVisor answers them in user space; a seccomp allow-list, no capabilities, a separate user ID |
| Guest to host processes | Frames on two pipes | Strict, length-limited JSON with HMAC and sequence number. Three bad frames end the run |
| Guest to network | HTTP to one address and port | nftables drops all else; no route, DNS or IPv6; the proxy checks host, method and path |
| Upstream to guest | Replies | Size limits; exact-byte search for the credential; redirects are not followed |
| Guest to artifacts | Named files | Freeze, `openat2` without links or mount crossings, type and size checks, patch rules, always "untrusted" |
| Caller to service | API requests | Verified token; operator-defined profiles and policies; row-level security |
| API to host | A run ID in a queue | The host reads the run from PostgreSQL. The API has no access to the host |

## Rules, enforcement and proof

The tests are listed in [PROGRESS.md](PROGRESS.md).

| Rule | Enforced by |
|---|---|
| R1 no credential inside | Only the proxy process has it; it runs as its own user with a clean environment |
| R2 only through the proxy | Link down until install; nftables; `SO_BINDTODEVICE`; one DNS lookup, then a pinned address |
| R3 never reused | One-way states in a database trigger |
| R4 safe export | Kernel path resolution on open descriptors, not checks on names |
| R5 limits outside the guest | Host cgroup, tmpfs limits, host timers; process and descriptor limits by the sandbox's kernel |
| R6 revoke, clean, then release | Teardown order; a trigger refuses to release quota early |
| R7 refuse when unprotected | Checks at start and before every sandbox |
| R8 guest output is no evidence | Schema: the guest is not a possible event source |

## Remaining risks

1. **A gVisor bug together with a host kernel bug** gives the attacker the host. A hardware virtual machine would add a stronger
   layer (DESIGN D1 and D12).
2. **The host container is privileged.** Here, an attacker who takes over `hostd` or gVisor's outer process as root owns the WSL machine.
   Production needs dedicated machines that hold nothing else.
3. **Install can leak data through allowed requests.** The guest can hide data in package names under an allowed prefix. Do not put
   secrets in the input. Tests run without any network.
4. **The credential can be misused, not stolen.** During install, the guest can make any request that the policy allows.
5. **An encoded copy of a credential in a reply would pass.** The search covers the raw value and common encodings only, and compressed replies are refused.
6. **A clean patch can still be malicious.** The gate checks form and paths, not intent. A person must review it.
7. **Side channels** (CPU caches, timing, load) between tenants on one host are not addressed. Use one host per tenant where it matters.
8. **Denial of service by many tenants.** Quotas hold per tenant. There is no fairness between tenants in the queue.
9. **Reported exit codes can lie.** "Succeeded" means that the guest said so.
10. **The operator is trusted:** a careless policy, such as a wide path prefix with a credential, weakens everything.
11. **Development settings.** The passwords and secrets in `docker-compose.yml` are public, the database connection is not encrypted, and
    the vault is a file. The production mode refuses the local token issuer and `runc-dev`, but not weak passwords.

`runc-dev` shares the host's kernel. It is for development, is marked `unsafe_for_hostile_code`, and must not run hostile code.
