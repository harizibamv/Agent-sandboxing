//go:build linux && sandboxhost

package hostops

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"agent-sandboxing/backend/internal/rpc"
)

// TestMeasureProcessCost prints what waiting processes cost the host. LimitsFor is based on it.
func TestMeasureProcessCost(t *testing.T) {
	stat := func(b *box) string {
		raw, err := readCgroup(host.cgroup(b.ID), "memory.stat")
		require.NoError(t, err)
		var out []string
		for line := range strings.SplitSeq(raw, "\n") {
			switch k, _, _ := strings.Cut(line, " "); k {
			case "anon", "shmem", "file", "kernel", "pagetables":
				out = append(out, line)
			}
		}
		cur, _ := readCgroup(host.cgroup(b.ID), "memory.current")
		pids, _ := readCgroup(host.cgroup(b.ID), "pids.current")
		return strings.Join(out, " ") + " current " + cur + " threads " + pids
	}
	for _, n := range []string{"1", "50", "100"} {
		b := newBox(t, 1024)
		t.Logf("idle          %s", stat(b))
		require.NoError(t, b.Conn.Send(rpc.RunCmd, rpc.RunCmdBody{ID: 1, Argv: []string{"/workspace/probe", "forkbomb", n, "3"}, Env: []string{}}))
		time.Sleep(2 * time.Second) // a measurement, not a check
		t.Logf("%3s processes %s", n, stat(b))
	}
}
