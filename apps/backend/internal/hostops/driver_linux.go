package hostops

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"agent-sandboxing/backend/internal/config"
	"agent-sandboxing/backend/internal/sandbox"

	"github.com/google/uuid"
)

const (
	safePath       = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	runtimeTimeout = 20 * time.Second
	// GVisorVersion is the release in the image. Another version has not been tested with this service.
	GVisorVersion = "release-20261228.0"
)

// ociDriver drives an OCI runtime binary directly. There is no Docker socket near hostile code.
type ociDriver struct {
	name    string
	tier    sandbox.IsolationTier
	bin     string
	flags   []string
	version string
	unsafe  bool
}

// NewDriver returns the configured driver. It never picks another one by itself (R7).
func NewDriver(cfg *config.Config) (sandbox.Driver, error) {
	root := filepath.Join(cfg.Host.RunDir, "runtime")
	switch cfg.Host.Driver {
	case sandbox.DriverGVisor:
		return &ociDriver{name: sandbox.DriverGVisor, tier: sandbox.TierUserKernel, bin: "runsc", version: GVisorVersion, flags: []string{
			"--root=" + root, "--platform=systrap", "--network=sandbox",
			// Defaults today, but stated so that a changed default cannot weaken us.
			"--oci-seccomp=true", "--host-uds=none", "--net-raw=false", "--host-fifo=none", "--overlay2=none", "--allow-packet-socket-write=false",
		}}, nil
	case sandbox.DriverRuncDev:
		if cfg.Primary.Env == config.EnvProduction {
			return nil, fmt.Errorf("%w: runc-dev shares the host kernel and is refused in production", ErrProtectionMissing)
		}
		return &ociDriver{name: sandbox.DriverRuncDev, tier: sandbox.TierSharedKernel, bin: "runc", unsafe: true, flags: []string{"--root=" + root}}, nil
	}
	return nil, fmt.Errorf("unknown driver %q", cfg.Host.Driver)
}

func (d *ociDriver) Name() string                { return d.name }
func (d *ociDriver) Tier() sandbox.IsolationTier { return d.tier }

func (d *ociDriver) command(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, d.bin, append(append([]string{}, d.flags...), args...)...) //nolint:gosec // fixed arguments
	// The runtime must not inherit this process's environment, which holds the database password.
	cmd.Env = []string{"PATH=" + safePath}
	return cmd
}

func (d *ociDriver) Check(ctx context.Context) (sandbox.Capabilities, error) {
	ctx, cancel := context.WithTimeout(ctx, runtimeTimeout)
	defer cancel()
	out, err := d.command(ctx, "--version").Output()
	if err != nil {
		return sandbox.Capabilities{}, fmt.Errorf("%w: %s does not run: %w", ErrProtectionMissing, d.bin, err)
	}
	first, _, _ := strings.Cut(string(out), "\n")
	if d.version != "" && !strings.HasSuffix(strings.TrimSpace(first), d.version) {
		return sandbox.Capabilities{}, fmt.Errorf("%w: want %s, found %q", ErrProtectionMissing, d.version, first)
	}
	return sandbox.Capabilities{Driver: d.name, Tier: d.tier, Version: strings.TrimSpace(first), Unsafe: d.unsafe}, nil
}

func (d *ociDriver) Create(ctx context.Context, s sandbox.Spec) error {
	if err := sandbox.WriteBundle(s); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, runtimeTimeout)
	defer cancel()
	create := d.command(ctx, "create", "--bundle", s.BundleDir, s.ID.String())
	create.Stdin, create.Stdout, create.Stderr = s.Stdin, s.Stdout, s.Stderr
	if err := create.Run(); err != nil {
		return fmt.Errorf("%s create: %w: %s", d.bin, err, tail(s.Stderr))
	}
	if out, err := d.command(ctx, "start", s.ID.String()).CombinedOutput(); err != nil {
		return fmt.Errorf("%s start: %w: %s", d.bin, err, bytes.TrimSpace(out))
	}
	return nil
}

func tail(f *os.File) string {
	raw, err := os.ReadFile(f.Name())
	if err != nil {
		return ""
	}
	const keep = 600
	return string(raw[max(0, len(raw)-keep):])
}

func (d *ociDriver) Destroy(ctx context.Context, id uuid.UUID) error {
	ctx, cancel := context.WithTimeout(ctx, runtimeTimeout)
	defer cancel()
	out, err := d.command(ctx, "delete", "--force", id.String()).CombinedOutput()
	if err == nil {
		return nil
	}
	known, listErr := d.List(ctx)
	if listErr != nil {
		return listErr
	}
	for _, k := range known {
		if k == id {
			return fmt.Errorf("%s delete: %w: %s", d.bin, err, bytes.TrimSpace(out))
		}
	}
	return nil
}

func (d *ociDriver) List(ctx context.Context) ([]uuid.UUID, error) {
	ctx, cancel := context.WithTimeout(ctx, runtimeTimeout)
	defer cancel()
	out, err := d.command(ctx, "list", "--format=json").Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return nil, fmt.Errorf("%s list: %w: %s", d.bin, err, bytes.TrimSpace(exit.Stderr))
		}
		return nil, fmt.Errorf("%s list: %w", d.bin, err)
	}
	var items []struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(out, &items); err != nil {
		return nil, fmt.Errorf("%s list: %w", d.bin, err)
	}
	ids := make([]uuid.UUID, 0, len(items))
	for _, it := range items {
		if id, err := uuid.Parse(it.ID); err == nil {
			ids = append(ids, id)
		}
	}
	return ids, nil
}
