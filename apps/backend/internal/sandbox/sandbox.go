// Package sandbox defines the driver interface and builds the hardened OCI bundle that both drivers use.
package sandbox

import (
	"context"
	"os"

	"github.com/google/uuid"
)

// IsolationTier says what stands between the guest and the host kernel.
type IsolationTier string

const (
	TierSharedKernel IsolationTier = "shared_kernel"
	TierUserKernel   IsolationTier = "user_kernel"
)

const (
	// DriverGVisor is the default driver.
	DriverGVisor = "gvisor"
	// DriverRuncDev shares the host kernel. It is not suitable for hostile code.
	DriverRuncDev = "runc-dev"
)

// Limits are enforced by the host cgroup, host tmpfs and the Sentry (R5).
type Limits struct {
	VCPU            int
	MemoryMiB       int
	WorkspaceMiB    int
	WorkspaceInodes int
	TmpMiB          int
	// GuestProcs is the soft limit; a fork beyond it fails with EAGAIN.
	GuestProcs int
	// HostPids is the hard limit on host threads, a backstop above GuestProcs.
	HostPids  int
	OpenFiles int
}

const (
	maxWorkspaceMiB = 512
	workspaceInodes = 10_000
	tmpMiB          = 32
	minGuestProcs   = 64
	maxGuestProcs   = 256
	// Under gVisor each small process was measured to use 3.3 to 4.1 MiB of host memory (TestMeasureProcessCost). With
	// one process per 5 MiB, a fork bomb meets EAGAIN before the memory limit, so the run can go on.
	mibPerProc = 5
	// MinMemoryMiB is the smallest sandbox in which that holds.
	MinMemoryMiB      = 256
	hostPids          = 2048
	openFiles         = 1024
	workspaceFraction = 2
)

// LimitsFor derives the full set from what a caller may choose. The workspace is in memory, so it gets
// half of the allowance: a full disk then fails with ENOSPC before the memory limit is reached.
func LimitsFor(vcpu, memoryMiB int) Limits {
	return Limits{
		VCPU: vcpu, MemoryMiB: memoryMiB, WorkspaceMiB: min(memoryMiB/workspaceFraction, maxWorkspaceMiB), WorkspaceInodes: workspaceInodes,
		TmpMiB: tmpMiB, GuestProcs: min(max(memoryMiB/mibPerProc, minGuestProcs), maxGuestProcs), HostPids: hostPids, OpenFiles: openFiles,
	}
}

// Spec is everything needed to create one sandbox. It never contains a credential, tenant or run.
type Spec struct {
	ID         uuid.UUID
	UID        uint32
	BundleDir  string
	Rootfs     string
	Workspace  string
	MachineID  string
	NetnsPath  string
	CgroupPath string
	Limits     Limits
	Stdin      *os.File
	Stdout     *os.File
	Stderr     *os.File
}

// Capabilities is the result of a driver check.
type Capabilities struct {
	Driver  string        `json:"driver"`
	Tier    IsolationTier `json:"tier"`
	Version string        `json:"version"`
	Unsafe  bool          `json:"unsafe_for_hostile_code"`
}

// Driver starts and removes sandboxes. Freezing and killing go through the host cgroup, which works the
// same way for every driver and does not ask the runtime for anything.
type Driver interface {
	Name() string
	Tier() IsolationTier
	// Check fails if the driver cannot give its full protection on this host (R7).
	Check(ctx context.Context) (Capabilities, error)
	// Create starts the guest agent.
	Create(ctx context.Context, spec Spec) error
	// Destroy removes the runtime's own state. It is safe to repeat.
	Destroy(ctx context.Context, id uuid.UUID) error
	// List returns every sandbox the runtime knows about.
	List(ctx context.Context) ([]uuid.UUID, error)
}
