package hostops

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
)

func (h *Host) aliveFile() string { return filepath.Join(h.opt.RunDir, "hostd.alive") }

// TouchAlive says that this hostd process is running.
func (h *Host) TouchAlive() error {
	return os.WriteFile(h.aliveFile(), []byte(h.opt.Instance), 0o600)
}

// Alive returns the instance that last wrote the file, and whether that was recent.
func (h *Host) Alive(within time.Duration) (instance string, fresh bool) {
	st, err := os.Stat(h.aliveFile())
	if err != nil {
		return "", false
	}
	raw, err := os.ReadFile(h.aliveFile())
	return strings.TrimSpace(string(raw)), err == nil && time.Since(st.ModTime()) < within
}

// Abandon gives a sandbox to the reaper after a failed teardown.
func (h *Host) Abandon(id uuid.UUID) {
	if m, err := h.ReadMeta(id); err == nil {
		m.Owner = "abandoned"
		_ = h.writeMeta(m)
	}
}

// StateIDs lists sandboxes that have a state directory. It is cheap enough to call every second.
func (h *Host) StateIDs() []uuid.UUID {
	entries, err := os.ReadDir(filepath.Join(h.opt.RunDir, "s"))
	if err != nil {
		return nil
	}
	var out []uuid.UUID
	for _, e := range entries {
		if id, err := uuid.Parse(e.Name()); err == nil {
			out = append(out, id)
		}
	}
	return out
}

// Dead reports that no process of the sandbox is left.
func (h *Host) Dead(id uuid.UUID) bool {
	n, err := h.cgroupEvent(id, "cgroup.events", "populated")
	return err != nil || n == 0
}
