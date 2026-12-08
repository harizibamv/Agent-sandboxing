package sandbox

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"github.com/stretchr/testify/require"
)

func testSpec() Spec {
	return Spec{ID: uuid.New(), UID: GuestUID(7), BundleDir: "/b", Rootfs: "/r", Workspace: "/w", MachineID: "/m", NetnsPath: "/n", CgroupPath: "/c", Limits: LimitsFor(1, 256)}
}

func TestR5_BundleIsHardened(t *testing.T) {
	s := OCISpec(testSpec())
	require.True(t, s.Root.Readonly)
	require.True(t, s.Process.NoNewPrivileges)
	require.EqualValues(t, 100_007, s.Process.User.UID)
	c := s.Process.Capabilities
	require.Empty(t, append(append(append(append(c.Bounding, c.Effective...), c.Permitted...), c.Inheritable...), c.Ambient...))
	require.EqualValues(t, 256<<20, *s.Linux.Resources.Memory.Limit)
	require.Equal(t, specs.ActErrno, s.Linux.Seccomp.DefaultAction)
	ns := map[specs.LinuxNamespaceType]string{}
	for _, n := range s.Linux.Namespaces {
		ns[n.Type] = n.Path
	}
	require.Equal(t, "/n", ns[specs.NetworkNamespace], "never the host's network")
	require.Contains(t, ns, specs.PIDNamespace)
}

func TestR5_DangerousSystemCallsAreNotAllowed(t *testing.T) {
	allowed := map[string]bool{}
	for _, rule := range seccomp().Syscalls {
		for _, n := range rule.Names {
			if rule.Action == specs.ActAllow {
				allowed[n] = true
			}
		}
	}
	for _, n := range strings.Fields(`ptrace process_vm_readv process_vm_writev mount umount2 pivot_root bpf kexec_load io_uring_setup
		io_uring_enter unshare setns chroot open_by_handle_at name_to_handle_at perf_event_open userfaultfd init_module mknod mknodat keyctl
		add_key reboot swapon settimeofday clock_settime clone3 fsopen move_mount open_tree quotactl acct`) {
		require.False(t, allowed[n], n)
	}
}

// Diagram 4, "never mounted": the mount list is closed, and no host path appears except the two we create.
func TestR1_NothingFromTheHostIsMounted(t *testing.T) {
	s := OCISpec(testSpec())
	for _, m := range s.Mounts {
		if m.Type == "bind" {
			require.Contains(t, []string{"/w", "/m"}, m.Source)
		}
	}
	require.Len(t, s.Mounts, 6)
	raw, err := json.Marshal(s)
	require.NoError(t, err)
	for _, bad := range []string{"docker.sock", "/var/run", "/root", "/home", "credential", "SANDBOX_"} {
		require.NotContains(t, string(raw), bad)
	}
}
