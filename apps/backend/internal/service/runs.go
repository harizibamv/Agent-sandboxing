// Package service holds the business rules of the API.
package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"agent-sandboxing/backend/internal/auth"
	"agent-sandboxing/backend/internal/errs"
	"agent-sandboxing/backend/internal/lib/blob"
	"agent-sandboxing/backend/internal/lib/clock"
	"agent-sandboxing/backend/internal/lib/telemetry"
	"agent-sandboxing/backend/internal/model"
	"agent-sandboxing/backend/internal/policy"
	"agent-sandboxing/backend/internal/repository"

	"github.com/google/uuid"
)

// MaxInputBytes limits an uploaded archive.
const MaxInputBytes = 20 << 20

// RunStore is what this service needs from the repository.
type RunStore interface {
	CreateInput(ctx context.Context, in *model.Input) error
	Create(ctx context.Context, run *model.Run, dflt model.Quota) (*model.Run, bool, error)
	Get(ctx context.Context, tenantID string, id uuid.UUID) (*model.Run, error)
	List(ctx context.Context, tenantID string, before *uuid.UUID, limit int) ([]*model.Run, error)
	Cancel(ctx context.Context, tenantID string, id uuid.UUID) error
	Events(ctx context.Context, tenantID string, id uuid.UUID, after *uuid.UUID, limit int) ([]model.Event, error)
	Artifacts(ctx context.Context, tenantID string, runID uuid.UUID) ([]model.Artifact, error)
}

// Runs is the run service.
type Runs struct {
	store  RunStore
	blobs  blob.Store
	policy *policy.File
	quota  model.Quota
}

func NewRuns(store RunStore, blobs blob.Store, p *policy.File, q model.Quota) *Runs {
	return &Runs{store: store, blobs: blobs, policy: p, quota: q}
}

// CommandSpec is one requested command.
type CommandSpec struct {
	Argv           []string `json:"argv"`
	TimeoutSeconds int      `json:"timeout_seconds"`
}

// RunSpec is a validated request. It names a profile and a policy; it cannot define them.
type RunSpec struct {
	InputID      uuid.UUID    `json:"input_id"`
	Profile      string       `json:"profile"`
	EgressPolicy string       `json:"egress_policy"`
	Install      *CommandSpec `json:"install"`
	Test         CommandSpec  `json:"test"`
	VCPU         int          `json:"vcpu"`
	MemoryMiB    int          `json:"memory_mib"`
	Exports      []string     `json:"exports"`
}

// SaveInput stores an uploaded archive. It is not opened here: only the confined helper on the
// sandbox host unpacks it.
func (s *Runs) SaveInput(ctx context.Context, id auth.Identity, body io.Reader) (*model.Input, error) {
	in := &model.Input{ID: clock.NewID(), TenantID: id.TenantID, UserID: id.UserID}
	key := "input/" + in.ID.String()
	sum, n, err := s.blobs.Put(ctx, key, body, MaxInputBytes)
	if errors.Is(err, blob.ErrTooLarge) {
		return nil, errs.NewTooLargeError("The archive is larger than 20 MiB")
	}
	if err != nil {
		return nil, fmt.Errorf("store input: %w", err)
	}
	if n == 0 {
		_ = s.blobs.Delete(ctx, key)
		return nil, errs.NewBadRequestError("The archive is empty", true, nil, nil, nil)
	}
	in.SHA256, in.SizeBytes = sum, n
	if err := s.store.CreateInput(ctx, in); err != nil {
		_ = s.blobs.Delete(ctx, key)
		return nil, err
	}
	return in, nil
}

// Create checks the request against the operator's policy and queues the run.
func (s *Runs) Create(ctx context.Context, id auth.Identity, key string, spec RunSpec) (*model.Run, bool, error) {
	prof, ok := s.policy.Profiles[spec.Profile]
	if !ok {
		return nil, false, invalid("profile", "is not a known profile")
	}
	if _, ok := s.policy.Policies[spec.EgressPolicy]; !ok {
		return nil, false, invalid("egress_policy", "is not a known policy")
	}
	run := &model.Run{
		ID: clock.NewID(), TenantID: id.TenantID, UserID: id.UserID, InputID: spec.InputID, Profile: spec.Profile,
		EgressPolicy: spec.EgressPolicy, VCPU: spec.VCPU, MemoryMiB: spec.MemoryMiB, Exports: spec.Exports,
		IdempotencyKey: key, TraceParent: telemetry.TraceParent(ctx),
	}
	if run.Exports == nil {
		run.Exports = []string{}
	}
	add := func(name string, c CommandSpec) error {
		if !prof.AllowsCommand(c.Argv) {
			return invalid(name+".argv", "starts a program the profile does not allow")
		}
		run.Commands = append(run.Commands, model.Command{Seq: len(run.Commands) + 1, Name: name, Argv: c.Argv, TimeoutSeconds: c.TimeoutSeconds})
		return nil
	}
	if spec.Install != nil {
		if err := add("install", *spec.Install); err != nil {
			return nil, false, err
		}
	}
	if err := add("test", spec.Test); err != nil {
		return nil, false, err
	}
	raw, err := json.Marshal(spec)
	if err != nil {
		return nil, false, fmt.Errorf("hash request: %w", err)
	}
	sum := sha256.Sum256(raw)
	run.RequestHash = hex.EncodeToString(sum[:])

	out, created, err := s.store.Create(ctx, run, s.quota)
	switch {
	case errors.Is(err, repository.ErrQuotaExceeded):
		return nil, false, errs.NewQuotaExceededError("The tenant has no free run capacity. Try again when a run has finished")
	case errors.Is(err, repository.ErrIdempotencyMismatch):
		return nil, false, errs.NewConflictError("IDEMPOTENCY_KEY_REUSED", "This Idempotency-Key was used with a different request")
	case errors.Is(err, repository.ErrNotFound):
		return nil, false, invalid("input_id", "does not exist")
	case err != nil:
		return nil, false, err
	}
	return out, created, nil
}

func (s *Runs) Get(ctx context.Context, id auth.Identity, runID uuid.UUID) (*model.Run, error) {
	r, err := s.store.Get(ctx, id.TenantID, runID)
	return r, notFound(err)
}

func (s *Runs) List(ctx context.Context, id auth.Identity, before *uuid.UUID, limit int) ([]*model.Run, error) {
	return s.store.List(ctx, id.TenantID, before, limit)
}

func (s *Runs) Cancel(ctx context.Context, id auth.Identity, runID uuid.UUID) (*model.Run, error) {
	if err := s.store.Cancel(ctx, id.TenantID, runID); err != nil {
		return nil, notFound(err)
	}
	return s.Get(ctx, id, runID)
}

func (s *Runs) Events(ctx context.Context, id auth.Identity, runID uuid.UUID, after *uuid.UUID, limit int) ([]model.Event, error) {
	if _, err := s.Get(ctx, id, runID); err != nil {
		return nil, err
	}
	return s.store.Events(ctx, id.TenantID, runID, after, limit)
}

func (s *Runs) Artifacts(ctx context.Context, id auth.Identity, runID uuid.UUID) ([]model.Artifact, error) {
	if _, err := s.Get(ctx, id, runID); err != nil {
		return nil, err
	}
	return s.store.Artifacts(ctx, id.TenantID, runID)
}

// OpenArtifact returns an accepted file.
func (s *Runs) OpenArtifact(ctx context.Context, id auth.Identity, runID, artifactID uuid.UUID) (*model.Artifact, io.ReadCloser, error) {
	list, err := s.Artifacts(ctx, id, runID)
	if err != nil {
		return nil, nil, err
	}
	for i := range list {
		if a := &list[i]; a.ID == artifactID && a.Status == "accepted" {
			r, _, err := s.blobs.Open(ctx, "artifact/"+a.ID.String())
			if errors.Is(err, blob.ErrNotFound) {
				break
			}
			return a, r, err
		}
	}
	return nil, nil, errs.NewNotFoundError("Artifact not found", true, nil)
}

// OpenLog returns the final output log.
func (s *Runs) OpenLog(ctx context.Context, runID uuid.UUID) (io.ReadCloser, error) {
	r, _, err := s.blobs.Open(ctx, "log/"+runID.String())
	return r, err
}

func notFound(err error) error {
	if errors.Is(err, repository.ErrNotFound) {
		return errs.NewNotFoundError("Run not found", true, nil)
	}
	return err
}

func invalid(field, msg string) error {
	return errs.NewBadRequestError("Validation failed", true, nil, []errs.FieldError{{Field: field, Error: msg}}, nil)
}
