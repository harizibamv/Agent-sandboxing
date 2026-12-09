# Runbook

`deploy/alerts.yml` holds the alerts. `docker compose --profile metrics up -d` starts Prometheus on
<http://127.0.0.1:18704/alerts>. Alert delivery (pager, chat) is not part of this project.

## First look

```bash
docker compose ps
docker compose logs --since 10m host worker api
docker compose exec -T host sandbox check        # are all protections present?
curl -s http://127.0.0.1:18700/readyz
```

Follow one run by its ID: `docker compose logs | grep <run_id>`. The same `trace_id` is in the API's and the host's lines.

What is on the host now, and what the database believes:

```bash
docker compose exec -T host sh -c 'ls /run/sandbox/s; ls /sys/fs/cgroup/sandboxes | grep -; ls /sys/class/net | grep ^vh; runsc --root=/run/sandbox/runtime list'
docker compose exec -T postgres psql -U sandbox_owner sandbox -c \
  "SELECT id, state, run_id, lease_expires_at, steps FROM sandboxes WHERE state <> 'destroyed'"
```

Both lists should have the same IDs. **Do not release quota by hand, and do not edit sandbox rows.** The database refuses to
release quota while cleanup is not confirmed. If it does refuse, something may still be running.

## Stop everything now

`docker compose kill host` ends every sandbox at once: they all live in that container. Leases expire, and after the next
start the reaper marks the runs `infra_error` and releases their quota (measured once: 57 s).

## Alerts

### ComponentStopped
The supervisor starts `hostd`, `proxy` and `reaper` again by itself, waiting 0.1 to 5 s. If the alert stays, a process fails at start.
1. Read `docker compose logs host`. "required protection is missing" means that the host refuses on purpose (R7): fix the
   protection named in the message, or restart the container, which sets the firewall and cgroups up again.
2. While `hostd` **and** the reaper are both down, limits hold and proxy access expires within 15 s, but deadlines are not
   enforced. Use "Stop everything now" if hostile code may be running.

### TeardownFailing
A step of the teardown failed. The reaper tries again every 5 to 30 s, and the quota stays held.
1. The `step` label and the log line name the step. `sandboxes.steps` shows which steps are confirmed.
2. If it never succeeds, restart the host container. Its cgroups, mounts and network links go away with it.

### OrphansRemoved
`hostd` died or a teardown was handed over. Cleanup worked, but the runs ended as `infra_error`. Look for the reason that
`hostd` ended: "process ended" in the log, or `memory.events` of the container.

### DeadlineLate
The host has too little CPU, or `hostd` was stuck and the reaper acted. Lower `SANDBOX_SLOTS`.

### OutboxBacklog
The worker cannot reach Redis or PostgreSQL. Runs are safe in PostgreSQL and start when the relay works again. If Redis lost
its data, nothing needs to be done: queued runs without a message are published again after 2 minutes.

### RateLimitWithoutRedis
Each API process now allows a quarter of the normal rate. Live output is off as well; the final log is still kept. Bring Redis back.

### WarmPoolEmpty
Runs still start, but cold. Look for "cannot create a pool sandbox" in the host log. The usual cause is memory.
With `WARM_POOL=0` this alert is always on: silence it.

### InfraErrors
Read the `reason` in "run finished" lines. `host_lost`: see OrphansRemoved. `network_unavailable`: the proxy ended during an
install. `unpack_failed`: read the error in the "unpack failed" line. `input_unavailable` or `export_unavailable`: the blob volume is full or not readable.
These runs are not repeated automatically, because hostile code may already have used the network.

### ManyDenials
Refusals are normal: a package that looks for an unlisted host causes them. They are not evidence of a break-in. Look at the
`security_events` of the runs. If a tool needs a host, an operator can add it to `deploy/policies.json`; a caller cannot.

## If you suspect an escape

1. `docker compose kill host`. In production, isolate the machine and keep its disk and memory for analysis.
2. Replace the credentials that the proxy held (`deploy/dev/credentials.json` here) and the `sandbox_host` password.
3. Use `security_events`, proxy events and host logs. Do not use guest output as evidence (R8).
4. Treat every artifact of the affected runs as hostile.

## Routine work

| Task | How |
|---|---|
| Change policies or credentials | Edit the file, then `docker compose restart host api` |
| Update gVisor | Change release and hash in `deploy/Dockerfile` **and** `GVisorVersion`, then run `task test:failure`. A different version is refused at start |
| Restart the host without losing runs | `docker compose stop host` waits up to 25 s for active runs; the others end as `infra_error` |
| Retention | Automatic, every hour: see DESIGN section 10 |
