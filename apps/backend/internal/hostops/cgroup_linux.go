// Package hostops creates, checks and removes everything a sandbox owns on the host. hostd and the reaper
// share it, so either of them can finish a teardown that the other one started.
package hostops

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"agent-sandboxing/backend/internal/sandbox"

	"github.com/google/uuid"
	"golang.org/x/sys/unix"
)

const (
	cgroupParent = "sandboxes"
	pollEvery    = 5 * time.Millisecond
	killTimeout  = 10 * time.Second
	// FreezeTimeout is how long a freeze may take. After that the export is skipped.
	FreezeTimeout = time.Second
)

// Cgroup layout: sandboxes/<id> carries the limits. Its children are "c" (the runtime puts the container there)
// and "helper" (the input unpacker). The limits do not depend on how a runtime reads the OCI resources.
func (h *Host) cgroup(id uuid.UUID, sub ...string) string {
	return filepath.Join(append([]string{h.opt.CgroupRoot, cgroupParent, id.String()}, sub...)...)
}

// CgroupsPath is the value for the OCI spec.
func CgroupsPath(id uuid.UUID) string { return "/" + cgroupParent + "/" + id.String() + "/c" }

// SetupCgroups moves the current processes into a leaf so that controllers can be delegated.
func SetupCgroups(root string) error {
	leaf := filepath.Join(root, "init")
	if err := os.MkdirAll(leaf, 0o755); err != nil { //nolint:gosec // cgroupfs
		return fmt.Errorf("create init cgroup: %w", err)
	}
	raw, err := os.ReadFile(filepath.Join(root, "cgroup.procs")) //nolint:gosec // fixed path
	if err != nil {
		return fmt.Errorf("read cgroup.procs: %w", err)
	}
	for _, pid := range strings.Fields(string(raw)) {
		if err := os.WriteFile(filepath.Join(leaf, "cgroup.procs"), []byte(pid), 0o600); err != nil && !errors.Is(err, unix.ESRCH) && !errors.Is(err, unix.EINVAL) {
			return fmt.Errorf("move process to init cgroup: %w", err)
		}
	}
	for _, dir := range []string{root, filepath.Join(root, cgroupParent)} {
		if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // cgroupfs
			return fmt.Errorf("create cgroup: %w", err)
		}
		if err := writeCgroup(dir, "cgroup.subtree_control", "+cpu +memory +pids"); err != nil {
			return err
		}
	}
	return nil
}

func writeCgroup(dir, file, value string) error {
	if err := os.WriteFile(filepath.Join(dir, file), []byte(value), 0o600); err != nil {
		return fmt.Errorf("set %s: %w", file, err)
	}
	return nil
}

func readCgroup(dir, file string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(dir, file)) //nolint:gosec // cgroupfs
	return strings.TrimSpace(string(raw)), err
}

func cgroupLimits(l sandbox.Limits) map[string]string {
	return map[string]string{
		"memory.max":       strconv.Itoa(l.MemoryMiB << 20),
		"memory.swap.max":  "0",
		"memory.oom.group": "1",
		"pids.max":         strconv.Itoa(l.HostPids),
		"cpu.max":          fmt.Sprintf("%d 100000", l.VCPU*100_000),
	}
}

func (h *Host) createCgroup(id uuid.UUID, l sandbox.Limits) error {
	dir := h.cgroup(id)
	if err := os.Mkdir(dir, 0o755); err != nil { //nolint:gosec // cgroupfs
		return fmt.Errorf("create cgroup: %w", err)
	}
	for file, value := range cgroupLimits(l) {
		if err := writeCgroup(dir, file, value); err != nil {
			return err
		}
	}
	if err := writeCgroup(dir, "cgroup.subtree_control", "+cpu +memory +pids"); err != nil {
		return err
	}
	if err := os.Mkdir(h.cgroup(id, "helper"), 0o755); err != nil { //nolint:gosec // cgroupfs
		return fmt.Errorf("create helper cgroup: %w", err)
	}
	return nil
}

func (h *Host) verifyCgroup(id uuid.UUID, l sandbox.Limits) error {
	for file, want := range cgroupLimits(l) {
		got, err := readCgroup(h.cgroup(id), file)
		if err != nil || got != want {
			return fmt.Errorf("limit %s is %q, want %q (%w)", file, got, want, errOrMismatch(err))
		}
	}
	if procs, err := readCgroup(h.cgroup(id, "c"), "cgroup.procs"); err != nil || procs == "" {
		return fmt.Errorf("the runtime is not inside the sandbox cgroup: %w", errOrMismatch(err))
	}
	return nil
}

func errOrMismatch(err error) error {
	if err != nil {
		return err
	}
	return ErrProtectionMissing
}

func (h *Host) cgroupEvent(id uuid.UUID, file, key string) (int64, error) {
	raw, err := readCgroup(h.cgroup(id), file)
	if err != nil {
		return 0, err
	}
	for line := range strings.SplitSeq(raw, "\n") {
		if k, v, ok := strings.Cut(line, " "); ok && k == key {
			return strconv.ParseInt(v, 10, 64)
		}
	}
	return 0, fmt.Errorf("%s has no %s", file, key)
}

func (h *Host) waitCgroupEvent(ctx context.Context, id uuid.UUID, key string, want int64, limit time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	t := time.NewTicker(pollEvery)
	defer t.Stop()
	for {
		got, err := h.cgroupEvent(id, "cgroup.events", key)
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ENODEV) || (err == nil && got == want) {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("cgroup did not reach %s=%d: %w", key, want, ctx.Err())
		case <-t.C:
		}
	}
}

// Freeze stops every process of the sandbox and returns once the kernel confirms it.
func (h *Host) Freeze(ctx context.Context, id uuid.UUID) error {
	err := writeCgroup(h.cgroup(id), "cgroup.freeze", "1")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return h.waitCgroupEvent(ctx, id, "frozen", 1, FreezeTimeout)
}

// Kill ends every process of the sandbox, frozen or not, whatever signals the guest ignores.
func (h *Host) Kill(ctx context.Context, id uuid.UUID) error {
	err := writeCgroup(h.cgroup(id), "cgroup.kill", "1")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return h.waitCgroupEvent(ctx, id, "populated", 0, killTimeout)
}

func (h *Host) removeCgroup(id uuid.UUID) error {
	for _, dir := range []string{h.cgroup(id, "c"), h.cgroup(id, "helper"), h.cgroup(id)} {
		if err := removeTree(dir); err != nil {
			return fmt.Errorf("remove cgroup: %w", err)
		}
	}
	return nil
}

// removeTree removes nested cgroup directories. Files in cgroupfs cannot be deleted one by one.
func removeTree(dir string) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			if err := removeTree(filepath.Join(dir, e.Name())); err != nil {
				return err
			}
		}
	}
	if err := unix.Rmdir(dir); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	return nil
}

// LimitEvents is what the kernel counted. The guest cannot change it.
type LimitEvents struct {
	OOMKills   int64
	PidsMax    int64
	NetDropped int64
}

// Observe reads the counters. Call it before the cgroup is removed.
func (h *Host) Observe(ctx context.Context, id uuid.UUID) LimitEvents {
	var e LimitEvents
	e.OOMKills, _ = h.cgroupEvent(id, "memory.events", "oom_kill") //nolint:errcheck // zero if the cgroup is gone
	e.PidsMax, _ = h.cgroupEvent(id, "pids.events", "max")         //nolint:errcheck // same
	e.NetDropped = dropCount(ctx, id)
	return e
}
