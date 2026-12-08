-- Roles. The owner runs migrations and owns tables; the services never do, so row-level security
-- applies to them. Passwords are set by `sandbox migrate` from its environment.
DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'sandbox_api') THEN CREATE ROLE sandbox_api LOGIN; END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'sandbox_worker') THEN CREATE ROLE sandbox_worker LOGIN; END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'sandbox_host') THEN CREATE ROLE sandbox_host LOGIN; END IF;
END $$;

CREATE TABLE tenant_quotas (
  tenant_id      text PRIMARY KEY CHECK (length(tenant_id) BETWEEN 1 AND 128),
  max_runs       int NOT NULL CHECK (max_runs >= 0),
  max_vcpu       int NOT NULL CHECK (max_vcpu >= 0),
  max_memory_mib int NOT NULL CHECK (max_memory_mib >= 0),
  created_at     timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE inputs (
  id         uuid PRIMARY KEY,
  tenant_id  text NOT NULL,
  user_id    text NOT NULL,
  sha256     text NOT NULL,
  size_bytes bigint NOT NULL CHECK (size_bytes > 0),
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX inputs_tenant_created ON inputs (tenant_id, created_at);
CREATE INDEX inputs_created ON inputs (created_at);

CREATE TABLE runs (
  id                  uuid PRIMARY KEY,
  tenant_id           text NOT NULL,
  user_id             text NOT NULL,
  idempotency_key     text NOT NULL,
  request_hash        text NOT NULL,
  input_id            uuid NOT NULL,
  profile             text NOT NULL,
  egress_policy       text NOT NULL,
  vcpu                int NOT NULL CHECK (vcpu > 0),
  memory_mib          int NOT NULL CHECK (memory_mib > 0),
  exports             text[] NOT NULL DEFAULT '{}',
  state               text NOT NULL DEFAULT 'queued'
    CHECK (state IN ('queued','starting','running','finalizing','succeeded','failed','timed_out','cancelled','infra_error')),
  reason              text NOT NULL DEFAULT '',
  isolation_tier      text NOT NULL DEFAULT '',
  driver              text NOT NULL DEFAULT '',
  unsafe_for_hostile_code boolean NOT NULL DEFAULT false,
  warm_start          boolean,
  start_ms            int,
  output_truncated    boolean NOT NULL DEFAULT false,
  host_id             text,
  cancel_requested_at timestamptz,
  created_at          timestamptz NOT NULL DEFAULT now(),
  claimed_at          timestamptz,
  finished_at         timestamptz,
  deadline_at         timestamptz,
  trace_parent        text NOT NULL DEFAULT '',
  UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX runs_tenant_id ON runs (tenant_id, id DESC);
CREATE INDEX runs_active ON runs (state, created_at) WHERE state IN ('queued','starting','running','finalizing');
CREATE INDEX runs_created ON runs (created_at);

CREATE FUNCTION run_state_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.state = OLD.state THEN RETURN NEW; END IF;
  IF (OLD.state = 'queued'     AND NEW.state IN ('starting','cancelled','infra_error'))
  OR (OLD.state = 'starting'   AND NEW.state IN ('queued','running','finalizing','failed','timed_out','cancelled','infra_error'))
  OR (OLD.state = 'running'    AND NEW.state IN ('finalizing','failed','timed_out','cancelled','infra_error'))
  OR (OLD.state = 'finalizing' AND NEW.state IN ('succeeded','failed','timed_out','cancelled','infra_error'))
  THEN RETURN NEW; END IF;
  RAISE EXCEPTION 'illegal run state change % -> %', OLD.state, NEW.state USING ERRCODE = 'check_violation';
END $$;
CREATE TRIGGER run_state_guard BEFORE UPDATE OF state ON runs FOR EACH ROW EXECUTE FUNCTION run_state_guard();

CREATE TABLE run_commands (
  run_id             uuid NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  seq                int NOT NULL,
  tenant_id          text NOT NULL,
  name               text NOT NULL CHECK (name IN ('install','test')),
  argv               text[] NOT NULL,
  timeout_seconds    int NOT NULL CHECK (timeout_seconds > 0),
  -- The exit code is what the guest said. It is a claim, not evidence (R8).
  reported_exit_code int,
  started_at         timestamptz,
  finished_at        timestamptz,
  PRIMARY KEY (run_id, seq)
);

CREATE TABLE hosts (
  id           text PRIMARY KEY,
  driver       text NOT NULL,
  slots        int NOT NULL,
  capabilities jsonb NOT NULL,
  last_seen_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE sandboxes (
  id               uuid PRIMARY KEY,
  host_id          text NOT NULL,
  driver           text NOT NULL,
  run_id           uuid UNIQUE REFERENCES runs(id) ON DELETE CASCADE,
  tenant_id        text,
  state            text NOT NULL DEFAULT 'creating'
    CHECK (state IN ('creating','ready','bound','tearing_down','destroyed')),
  steps            jsonb NOT NULL DEFAULT '{}',
  lease_expires_at timestamptz NOT NULL,
  created_at       timestamptz NOT NULL DEFAULT now(),
  bound_at         timestamptz,
  destroyed_at     timestamptz,
  CHECK (state <> 'bound' OR run_id IS NOT NULL),
  CHECK (state <> 'destroyed' OR steps ? 'confirm')
);
CREATE INDEX sandboxes_live ON sandboxes (host_id, lease_expires_at) WHERE state <> 'destroyed';
CREATE INDEX sandboxes_created ON sandboxes (created_at);

-- R3: states only move forward, and a sandbox can never change the run it belongs to.
CREATE FUNCTION sandbox_state_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.run_id IS NOT NULL AND NEW.run_id IS DISTINCT FROM OLD.run_id THEN
    RAISE EXCEPTION 'R3: sandbox % already belongs to a run', OLD.id USING ERRCODE = 'check_violation';
  END IF;
  IF OLD.run_id IS NULL AND NEW.run_id IS NOT NULL AND NOT (OLD.state = 'ready' AND NEW.state = 'bound') THEN
    RAISE EXCEPTION 'R3: only a ready sandbox can be bound' USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.state = OLD.state THEN RETURN NEW; END IF;
  IF (OLD.state = 'creating'     AND NEW.state IN ('ready','tearing_down'))
  OR (OLD.state = 'ready'        AND NEW.state IN ('bound','tearing_down'))
  OR (OLD.state = 'bound'        AND NEW.state = 'tearing_down')
  OR (OLD.state = 'tearing_down' AND NEW.state = 'destroyed')
  THEN RETURN NEW; END IF;
  RAISE EXCEPTION 'R3: illegal sandbox state change % -> %', OLD.state, NEW.state USING ERRCODE = 'check_violation';
END $$;
CREATE TRIGGER sandbox_state_guard BEFORE UPDATE ON sandboxes FOR EACH ROW EXECUTE FUNCTION sandbox_state_guard();

CREATE TABLE quota_reservations (
  run_id      uuid PRIMARY KEY REFERENCES runs(id) ON DELETE CASCADE,
  tenant_id   text NOT NULL,
  vcpu        int NOT NULL,
  memory_mib  int NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  released_at timestamptz
);
CREATE INDEX quota_open ON quota_reservations (tenant_id) WHERE released_at IS NULL;

-- R6: quota comes back only when no sandbox of this run is left.
CREATE FUNCTION quota_release_guard() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
  IF OLD.released_at IS NULL AND NEW.released_at IS NOT NULL THEN
    IF EXISTS (SELECT 1 FROM sandboxes WHERE run_id = NEW.run_id AND (state <> 'destroyed' OR NOT steps ? 'confirm')) THEN
      RAISE EXCEPTION 'R6: cleanup of run % is not confirmed', NEW.run_id USING ERRCODE = 'check_violation';
    END IF;
    IF EXISTS (SELECT 1 FROM runs WHERE id = NEW.run_id AND state IN ('queued','starting','running','finalizing')) THEN
      RAISE EXCEPTION 'R6: run % is not finished', NEW.run_id USING ERRCODE = 'check_violation';
    END IF;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER quota_release_guard BEFORE UPDATE ON quota_reservations FOR EACH ROW EXECUTE FUNCTION quota_release_guard();

CREATE TABLE capabilities (
  id         uuid PRIMARY KEY,
  sandbox_id uuid NOT NULL UNIQUE REFERENCES sandboxes(id) ON DELETE CASCADE,
  tenant_id  text NOT NULL,
  key_hash   text NOT NULL,
  policy     text NOT NULL,
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE run_events (
  id         uuid NOT NULL,
  run_id     uuid NOT NULL,
  tenant_id  text NOT NULL,
  type       text NOT NULL,
  detail     jsonb NOT NULL DEFAULT '{}',
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (created_at, id)
) PARTITION BY RANGE (created_at);
CREATE INDEX run_events_run ON run_events (run_id, id);

CREATE TABLE security_events (
  id         uuid NOT NULL,
  run_id     uuid,
  sandbox_id uuid NOT NULL,
  tenant_id  text NOT NULL,
  -- R8: only host components can be a source. There is no value for the guest.
  source     text NOT NULL CHECK (source IN ('rpc','proxy','capability','gate','cgroup','network','reaper','timer')),
  type       text NOT NULL,
  detail     jsonb NOT NULL DEFAULT '{}',
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (created_at, id)
) PARTITION BY RANGE (created_at);
CREATE INDEX security_events_tenant ON security_events (tenant_id, created_at);
CREATE INDEX security_events_run ON security_events (run_id, id);

CREATE TABLE artifacts (
  id         uuid PRIMARY KEY,
  run_id     uuid NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  tenant_id  text NOT NULL,
  path       text NOT NULL,
  status     text NOT NULL CHECK (status IN ('accepted','rejected')),
  reason     text NOT NULL DEFAULT '',
  sha256     text NOT NULL DEFAULT '',
  size_bytes bigint NOT NULL DEFAULT 0,
  -- The only value there is. Nothing in this service can mark guest output as trusted.
  trust      text NOT NULL DEFAULT 'untrusted' CHECK (trust = 'untrusted'),
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK (status = 'rejected' OR sha256 <> '')
);
CREATE INDEX artifacts_run ON artifacts (run_id);
CREATE INDEX artifacts_created ON artifacts (created_at);

CREATE TABLE outbox (
  id           uuid PRIMARY KEY,
  task         text NOT NULL,
  payload      jsonb NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  published_at timestamptz
);
CREATE INDEX outbox_pending ON outbox (created_at) WHERE published_at IS NULL;
CREATE INDEX outbox_published ON outbox (published_at) WHERE published_at IS NOT NULL;

-- Daily partitions. The worker may call these but does not own the tables.
CREATE FUNCTION ensure_partitions(from_day date, days int) RETURNS int
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE d date; parent text; n int := 0;
BEGIN
  IF days < 1 OR days > 60 THEN RAISE EXCEPTION 'days must be between 1 and 60'; END IF;
  PERFORM set_config('TimeZone', 'UTC', true);
  FOREACH parent IN ARRAY ARRAY['run_events','security_events'] LOOP
    FOR i IN 0..days-1 LOOP
      d := from_day + i;
      IF to_regclass(format('%I', parent || to_char(d, '_YYYYMMDD'))) IS NULL THEN
        EXECUTE format('CREATE TABLE %I PARTITION OF %I FOR VALUES FROM (%L) TO (%L)',
          parent || to_char(d, '_YYYYMMDD'), parent, d::timestamptz, (d + 1)::timestamptz);
        n := n + 1;
      END IF;
    END LOOP;
  END LOOP;
  RETURN n;
END $$;

CREATE FUNCTION drop_old_partitions(today date) RETURNS int
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE r record; n int := 0; keep int;
BEGIN
  FOR r IN SELECT c.relname AS child, p.relname AS parent FROM pg_inherits i
           JOIN pg_class c ON c.oid = i.inhrelid JOIN pg_class p ON p.oid = i.inhparent
           WHERE p.relname IN ('run_events','security_events') LOOP
    keep := CASE r.parent WHEN 'run_events' THEN 90 ELSE 180 END;
    IF to_date(right(r.child, 8), 'YYYYMMDD') < today - keep THEN
      EXECUTE format('DROP TABLE %I', r.child);
      n := n + 1;
    END IF;
  END LOOP;
  RETURN n;
END $$;
SELECT ensure_partitions((now() AT TIME ZONE 'UTC')::date - 1, 9);

-- Row-level security: the second barrier behind the tenant filter in every query.
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['tenant_quotas','inputs','runs','run_commands','quota_reservations','run_events','security_events','artifacts','sandboxes','capabilities'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format($p$CREATE POLICY tenant_only ON %I TO sandbox_api
      USING (tenant_id = current_setting('app.tenant_id', true))
      WITH CHECK (tenant_id = current_setting('app.tenant_id', true))$p$, t);
    -- The guard functions run as the owner. Without this policy an owner that is not a superuser would see no rows,
    -- and quota_release_guard would silently allow what it must refuse.
    EXECUTE format('CREATE POLICY owner ON %I TO CURRENT_USER USING (true) WITH CHECK (true)', t);
    EXECUTE format('CREATE POLICY platform ON %I TO sandbox_worker, sandbox_host USING (true) WITH CHECK (true)', t);
  END LOOP;
END $$;

REVOKE ALL ON FUNCTION ensure_partitions(date, int), drop_old_partitions(date) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ensure_partitions(date, int), drop_old_partitions(date) TO sandbox_worker;
GRANT USAGE ON SCHEMA public TO sandbox_api, sandbox_worker, sandbox_host;

GRANT SELECT, INSERT ON tenant_quotas, inputs, runs, run_commands, quota_reservations, run_events, outbox TO sandbox_api;
GRANT SELECT ON security_events, artifacts TO sandbox_api;
GRANT UPDATE (state, reason, cancel_requested_at, finished_at) ON runs TO sandbox_api;
GRANT UPDATE (released_at) ON quota_reservations TO sandbox_api;
-- FOR UPDATE on the quota row needs an UPDATE right on one column.
GRANT UPDATE (created_at) ON tenant_quotas TO sandbox_api;

GRANT SELECT, INSERT, UPDATE, DELETE ON outbox TO sandbox_worker;
GRANT SELECT, DELETE ON inputs, runs, artifacts, sandboxes, hosts TO sandbox_worker;
GRANT UPDATE (state, reason, finished_at) ON runs TO sandbox_worker;
GRANT SELECT ON quota_reservations TO sandbox_worker;
GRANT UPDATE (released_at) ON quota_reservations TO sandbox_worker;
GRANT INSERT ON run_events TO sandbox_worker;

GRANT SELECT, UPDATE ON runs, run_commands, quota_reservations TO sandbox_host;
GRANT SELECT ON inputs TO sandbox_host;
GRANT SELECT, INSERT, UPDATE ON hosts, sandboxes, capabilities TO sandbox_host;
GRANT INSERT ON run_events, security_events, artifacts, outbox TO sandbox_host;
GRANT SELECT ON artifacts, security_events TO sandbox_host;
---- create above / drop below ----
DROP TABLE outbox, artifacts, security_events, run_events, capabilities, quota_reservations, sandboxes, hosts, run_commands, runs, inputs, tenant_quotas CASCADE;
DROP FUNCTION run_state_guard, sandbox_state_guard, quota_release_guard, ensure_partitions, drop_old_partitions;
