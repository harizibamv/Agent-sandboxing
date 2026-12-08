// Package model holds the domain types.
package model

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
)

// RunState is the life of a run, as the host sees it.
type RunState string

const (
	RunQueued     RunState = "queued"
	RunStarting   RunState = "starting"
	RunRunning    RunState = "running"
	RunFinalizing RunState = "finalizing"
	RunSucceeded  RunState = "succeeded"
	RunFailed     RunState = "failed"
	RunTimedOut   RunState = "timed_out"
	RunCancelled  RunState = "cancelled"
	RunInfraError RunState = "infra_error"
)

// Terminal reports whether the state is final.
func (s RunState) Terminal() bool {
	switch s {
	case RunSucceeded, RunFailed, RunTimedOut, RunCancelled, RunInfraError:
		return true
	case RunQueued, RunStarting, RunRunning, RunFinalizing:
		return false
	}
	return false
}

// Run is one execution of untrusted code.
type Run struct {
	ID                   uuid.UUID  `json:"id"`
	TenantID             string     `json:"-"`
	UserID               string     `json:"-"`
	InputID              uuid.UUID  `json:"input_id"`
	Profile              string     `json:"profile"`
	EgressPolicy         string     `json:"egress_policy"`
	VCPU                 int        `json:"vcpu"`
	MemoryMiB            int        `json:"memory_mib"`
	Exports              []string   `json:"exports"`
	State                RunState   `json:"state"`
	Reason               string     `json:"reason,omitempty"`
	IsolationTier        string     `json:"isolation_tier,omitempty"`
	Driver               string     `json:"driver,omitempty"`
	UnsafeForHostileCode bool       `json:"unsafe_for_hostile_code"`
	WarmStart            *bool      `json:"warm_start,omitempty"`
	StartMS              *int       `json:"start_ms,omitempty"`
	OutputTruncated      bool       `json:"output_truncated"`
	CreatedAt            time.Time  `json:"created_at"`
	ClaimedAt            *time.Time `json:"claimed_at,omitempty"`
	FinishedAt           *time.Time `json:"finished_at,omitempty"`
	DeadlineAt           *time.Time `json:"deadline_at,omitempty"`
	Commands             []Command  `json:"commands,omitempty"`

	IdempotencyKey string `json:"-"`
	RequestHash    string `json:"-"`
	TraceParent    string `json:"-"`
}

// Command is one step of a run.
type Command struct {
	Seq            int      `json:"seq"`
	Name           string   `json:"name"`
	Argv           []string `json:"argv"`
	TimeoutSeconds int      `json:"timeout_seconds"`
	// ReportedExitCode is a claim made by the guest, not evidence.
	ReportedExitCode *int       `json:"reported_exit_code"`
	StartedAt        *time.Time `json:"started_at,omitempty"`
	FinishedAt       *time.Time `json:"finished_at,omitempty"`
}

// Input is an uploaded archive.
type Input struct {
	ID        uuid.UUID `json:"id"`
	TenantID  string    `json:"-"`
	UserID    string    `json:"-"`
	SHA256    string    `json:"sha256"`
	SizeBytes int64     `json:"size_bytes"`
	CreatedAt time.Time `json:"created_at"`
}

// Artifact is one export attempt, accepted or rejected.
type Artifact struct {
	ID        uuid.UUID `json:"id"`
	RunID     uuid.UUID `json:"run_id"`
	TenantID  string    `json:"-"`
	Path      string    `json:"path"`
	Status    string    `json:"status"`
	Reason    string    `json:"reason,omitempty"`
	SHA256    string    `json:"sha256,omitempty"`
	SizeBytes int64     `json:"size_bytes"`
	Trust     string    `json:"trust"`
	CreatedAt time.Time `json:"created_at"`
}

// Event is a line of a run's history. Category is "run" or "security".
type Event struct {
	ID        uuid.UUID       `json:"id"`
	Category  string          `json:"category"`
	Source    string          `json:"source"`
	Type      string          `json:"type"`
	Detail    json.RawMessage `json:"detail"`
	CreatedAt time.Time       `json:"created_at"`
}

// SecuritySource names the host component that saw something. There is no value for the guest (R8).
type SecuritySource string

const (
	SourceRPC        SecuritySource = "rpc"
	SourceProxy      SecuritySource = "proxy"
	SourceCapability SecuritySource = "capability"
	SourceGate       SecuritySource = "gate"
	SourceCgroup     SecuritySource = "cgroup"
	SourceNetwork    SecuritySource = "network"
	SourceReaper     SecuritySource = "reaper"
	SourceTimer      SecuritySource = "timer"
)

// SecurityEvent is something the host observed or refused.
type SecurityEvent struct {
	Source SecuritySource `json:"source"`
	Type   string         `json:"type"`
	Detail map[string]any `json:"detail"`
	At     time.Time      `json:"at"`
}

// SandboxState only moves forward. A database trigger enforces the same rule (R3).
type SandboxState string

const (
	SandboxCreating    SandboxState = "creating"
	SandboxReady       SandboxState = "ready"
	SandboxBound       SandboxState = "bound"
	SandboxTearingDown SandboxState = "tearing_down"
	SandboxDestroyed   SandboxState = "destroyed"
)

// TeardownStep is one of the seven steps in section 9 of the design.
type TeardownStep string

const (
	StepStop      TeardownStep = "stop"
	StepRevoke    TeardownStep = "revoke"
	StepExport    TeardownStep = "export"
	StepTerminate TeardownStep = "terminate"
	StepWipe      TeardownStep = "wipe"
	StepConfirm   TeardownStep = "confirm"
	StepRelease   TeardownStep = "release"
)

// Sandbox is the database's view of one sandbox.
type Sandbox struct {
	ID       uuid.UUID
	RunID    *uuid.UUID
	TenantID *string
	State    SandboxState
}

// Quota is a tenant's limit.
type Quota struct {
	MaxRuns, MaxVCPU, MaxMemoryMiB int
}
