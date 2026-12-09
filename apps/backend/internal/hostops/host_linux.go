package hostops

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
	"time"

	"agent-sandboxing/backend/internal/model"
	"agent-sandboxing/backend/internal/proxy"
	"agent-sandboxing/backend/internal/rpc"
	"agent-sandboxing/backend/internal/sandbox"

	"github.com/google/uuid"
	"golang.org/x/sys/unix"
)

// ErrProtectionMissing means a required protection is not in place. The sandbox or the host must not be used (R7).
var ErrProtectionMissing = errors.New("required protection is missing")

const (
	unpackTimeout = 30 * time.Second
	helloTimeout  = 10 * time.Second
)

// Options are the host's settings.
type Options struct {
	RunDir     string
	RootfsDir  string
	CgroupRoot string
	// Instance identifies one hostd process. The reaper uses it to see that the owner is gone.
	Instance string
	// Helper is the binary that runs `unpack`.
	Helper string
}

// Host does the privileged work.
type Host struct {
	opt    Options
	Driver sandbox.Driver
	Proxy  *proxy.Client
}

func New(opt Options, d sandbox.Driver, p *proxy.Client) *Host {
	return &Host{opt: opt, Driver: d, Proxy: p}
}

// Meta is the small file kept for each sandbox. It is written before anything else is created and removed
// last, so the reaper can always find what belongs to a sandbox, even without PostgreSQL.
type Meta struct {
	ID       uuid.UUID `json:"id"`
	Slot     int       `json:"slot"`
	Owner    string    `json:"owner"`
	Deadline time.Time `json:"deadline"`
}

func (h *Host) dir(id uuid.UUID, sub ...string) string {
	return filepath.Join(append([]string{h.opt.RunDir, "s", id.String()}, sub...)...)
}

func (h *Host) slotFile(n int) string { return filepath.Join(h.opt.RunDir, "slots", strconv.Itoa(n)) }

// SetupDirs creates the state directories.
func (h *Host) SetupDirs() error {
	for _, d := range []string{"s", "slots", "runtime"} {
		if err := os.MkdirAll(filepath.Join(h.opt.RunDir, d), 0o711); err != nil { //nolint:gosec // the unpack helper must pass through
			return fmt.Errorf("create state directory: %w", err)
		}
	}
	return os.Chmod(h.opt.RunDir, 0o711) //nolint:gosec // same
}

func (h *Host) writeMeta(m Meta) error {
	raw, err := json.Marshal(m)
	if err != nil {
		return fmt.Errorf("encode meta: %w", err)
	}
	tmp := h.dir(m.ID, "meta.tmp")
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("write meta: %w", err)
	}
	return os.Rename(tmp, h.dir(m.ID, "meta.json"))
}

// ReadMeta returns the state file of one sandbox.
func (h *Host) ReadMeta(id uuid.UUID) (Meta, error) {
	var m Meta
	raw, err := os.ReadFile(h.dir(id, "meta.json"))
	if err != nil {
		return m, fmt.Errorf("read meta: %w", err)
	}
	return m, json.Unmarshal(raw, &m)
}

// SetDeadline is written before guest code starts, so that the reaper can enforce it alone.
func (h *Host) SetDeadline(id uuid.UUID, at time.Time) error {
	m, err := h.ReadMeta(id)
	if err != nil {
		return err
	}
	m.Deadline = at
	return h.writeMeta(m)
}

func (h *Host) takeSlot(id uuid.UUID) (int, error) {
	var b [2]byte
	_, _ = rand.Read(b[:])
	start := int(b[0])<<8 | int(b[1])
	for i := range maxSlots {
		n := (start + i) % maxSlots
		f, err := os.OpenFile(h.slotFile(n), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return 0, fmt.Errorf("take network slot: %w", err)
		}
		_, err = f.WriteString(id.String())
		return n, errors.Join(err, f.Close())
	}
	return 0, errors.New("no free network slot")
}

// Instance is a running sandbox with an open command channel.
type Instance struct {
	ID      uuid.UUID
	Slot    int
	Limits  sandbox.Limits
	Profile string
	Conn    *rpc.Conn

	in, out *os.File
}

// Close closes the host ends of the channel.
func (i *Instance) Close() { _ = errors.Join(i.in.Close(), i.out.Close()) }

// Create builds a sandbox, reads every protection back, and waits for the agent. If anything is missing it
// returns an error and the caller must call Destroy.
func (h *Host) Create(ctx context.Context, id uuid.UUID, profile, rootfs string, lim sandbox.Limits, deadline time.Time) (*Instance, error) {
	rootDir := filepath.Join(h.opt.RootfsDir, rootfs)
	if st, err := os.Stat(rootDir); err != nil || !st.IsDir() {
		return nil, fmt.Errorf("root filesystem %q is not installed", rootfs)
	}
	for _, d := range []string{h.dir(id), h.dir(id, "bundle"), h.dir(id, "workspace")} {
		if err := os.Mkdir(d, 0o711); err != nil { //nolint:gosec // the unpack helper must pass through
			return nil, fmt.Errorf("create sandbox directory: %w", err)
		}
	}
	meta := Meta{ID: id, Slot: -1, Owner: h.opt.Instance, Deadline: deadline}
	if err := h.writeMeta(meta); err != nil {
		return nil, err
	}
	var err error
	if meta.Slot, err = h.takeSlot(id); err != nil {
		return nil, err
	}
	if err := h.writeMeta(meta); err != nil {
		return nil, err
	}
	if err := h.createCgroup(id, lim); err != nil {
		return nil, err
	}
	uid := sandbox.GuestUID(meta.Slot)
	opts := fmt.Sprintf("size=%dm,nr_inodes=%d,mode=0700,uid=%d,gid=%d", lim.WorkspaceMiB, lim.WorkspaceInodes, uid, uid)
	if err := unix.Mount("sandbox-"+short(id), h.dir(id, "workspace"), "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, opts); err != nil {
		return nil, fmt.Errorf("mount workspace: %w", err)
	}
	if err := createNetns(h.dir(id, "netns")); err != nil {
		return nil, err
	}
	if err := createLink(id, h.dir(id, "netns"), meta.Slot); err != nil {
		return nil, err
	}
	var machine [16]byte
	_, _ = rand.Read(machine[:])
	if err := os.WriteFile(h.dir(id, "machine-id"), []byte(hex.EncodeToString(machine[:])+"\n"), 0o444); err != nil { //nolint:gosec // the guest reads it
		return nil, fmt.Errorf("write machine id: %w", err)
	}
	inst, err := h.start(ctx, id, uid, rootDir, lim)
	if err != nil {
		return nil, err
	}
	inst.Slot, inst.Profile = meta.Slot, profile
	if err := errors.Join(h.verify(ctx, id, lim), awaitHello(inst)); err != nil {
		inst.Close()
		return nil, err
	}
	return inst, nil
}

func (h *Host) start(ctx context.Context, id uuid.UUID, uid uint32, rootDir string, lim sandbox.Limits) (*Instance, error) {
	guestIn, hostOut, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("create channel: %w", err)
	}
	defer func() { _ = guestIn.Close() }()
	hostIn, guestOut, err := os.Pipe()
	if err != nil {
		_ = hostOut.Close()
		return nil, fmt.Errorf("create channel: %w", err)
	}
	defer func() { _ = guestOut.Close() }()
	inst := &Instance{ID: id, Limits: lim, in: hostIn, out: hostOut}
	stderr, err := os.OpenFile(h.dir(id, "stderr"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		inst.Close()
		return nil, fmt.Errorf("open log: %w", err)
	}
	defer func() { _ = stderr.Close() }()
	// A fresh key per sandbox. It goes through the pipe, not through arguments or the environment.
	key := make([]byte, rpc.KeySize)
	_, _ = rand.Read(key)
	if _, err := hostOut.Write(key); err != nil {
		inst.Close()
		return nil, fmt.Errorf("send session key: %w", err)
	}
	inst.Conn = rpc.NewHost(hostIn, hostOut, key)
	err = h.Driver.Create(ctx, sandbox.Spec{
		ID: id, UID: uid, BundleDir: h.dir(id, "bundle"), Rootfs: rootDir, Workspace: h.dir(id, "workspace"), MachineID: h.dir(id, "machine-id"),
		NetnsPath: h.dir(id, "netns"), CgroupPath: CgroupsPath(id), Limits: lim, Stdin: guestIn, Stdout: guestOut, Stderr: stderr,
	})
	if err != nil {
		inst.Close()
		return nil, err
	}
	return inst, nil
}

func awaitHello(i *Instance) error {
	_ = i.in.SetReadDeadline(time.Now().Add(helloTimeout))
	defer func() { _ = i.in.SetReadDeadline(time.Time{}) }()
	f, err := i.Conn.Recv()
	if err != nil {
		return fmt.Errorf("guest agent did not answer: %w", err)
	}
	b, err := rpc.Decode[rpc.HelloBody](f)
	if err != nil || f.Type != rpc.Hello || b.Version != rpc.Version {
		return errors.New("guest agent has the wrong version")
	}
	return nil
}

// verify compares what the kernel reports with what was asked for (R7).
func (h *Host) verify(ctx context.Context, id uuid.UUID, lim sandbox.Limits) error {
	if err := h.verifyCgroup(id, lim); err != nil {
		return err
	}
	var fs unix.Statfs_t
	if err := unix.Statfs(h.dir(id, "workspace"), &fs); err != nil {
		return fmt.Errorf("check workspace: %w", err)
	}
	size := fs.Blocks * uint64(fs.Bsize)                                                                                 //nolint:gosec // never negative
	if fs.Type != unix.TMPFS_MAGIC || size != uint64(lim.WorkspaceMiB)<<20 || fs.Files != uint64(lim.WorkspaceInodes) || //nolint:gosec // small constants
		fs.Flags&unix.ST_NOSUID == 0 || fs.Flags&unix.ST_NODEV == 0 {
		return fmt.Errorf("%w: workspace limits", ErrProtectionMissing)
	}
	exists, up, err := linkState(id)
	if err != nil || !exists || up {
		return fmt.Errorf("%w: the link must exist and be down (%w)", ErrProtectionMissing, errOrMismatch(err))
	}
	return VerifyNetwork(ctx)
}

// Unpack extracts an input archive with an unprivileged helper that is charged to the sandbox's own cgroup.
func (h *Host) Unpack(ctx context.Context, id uuid.UUID, archive io.Reader) error {
	ctx, cancel := context.WithTimeout(ctx, unpackTimeout)
	defer cancel()
	m, err := h.ReadMeta(id)
	if err != nil {
		return err
	}
	uid := sandbox.GuestUID(m.Slot)
	cg, err := os.Open(h.cgroup(id, "helper"))
	if err != nil {
		return fmt.Errorf("open helper cgroup: %w", err)
	}
	defer func() { _ = cg.Close() }()
	cmd := exec.CommandContext(ctx, h.opt.Helper, "unpack", h.dir(id, "workspace")) //nolint:gosec // our own binary
	cmd.Env = []string{"PATH=" + safePath, "GOMAXPROCS=1", "GOMEMLIMIT=32MiB"}
	cmd.Dir = "/"
	cmd.Stdin = archive
	// No Pdeathsig: it fires when the starting *thread* ends, and createNetns ends threads. The helper has a timeout and
	// is in the sandbox's cgroup, which teardown kills.
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential:  &syscall.Credential{Uid: uid, Gid: uid},
		UseCgroupFD: true, CgroupFD: int(cg.Fd()), Cloneflags: syscall.CLONE_NEWNET | syscall.CLONE_NEWIPC,
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == ExitBadArchive {
			return &BadInputError{Message: string(out[:min(len(out), 200)])}
		}
		if errors.As(err, &exit) && exit.ExitCode() == exitNoSpace {
			return ErrNoSpace
		}
		return fmt.Errorf("unpack: %w: %s", err, out[:min(len(out), 200)])
	}
	return nil
}

// ExitBadArchive is the helper's exit code for an archive it rejected.
const ExitBadArchive = 65

// ErrNoSpace means that the input does not fit into the workspace.
var ErrNoSpace = errors.New("the workspace is full")

// BadInputError means the archive itself was rejected.
type BadInputError struct{ Message string }

func (e *BadInputError) Error() string { return "input rejected: " + e.Message }

// Workspace is the host path of the workspace, for the export gate.
func (h *Host) Workspace(id uuid.UUID) string { return h.dir(id, "workspace") }

// Hooks let hostd store what happened at each step. The reaper uses the same steps without an export.
type Hooks struct {
	Step func(step model.TeardownStep) error
	// Events receives what the proxy still had to report.
	Events func([]model.SecurityEvent)
	// Observed receives the kernel's counters before they are removed.
	Observed func(LimitEvents)
	// Export runs between revocation and termination. frozen is false if the freeze was not confirmed.
	Export func(frozen bool)
}

// StepError says which teardown step failed. The sandbox stays recorded and the reaper tries again.
type StepError struct {
	Step model.TeardownStep
	Err  error
}

func (e *StepError) Error() string { return "teardown step " + string(e.Step) + ": " + e.Err.Error() }
func (e *StepError) Unwrap() error { return e.Err }

// Destroy runs steps 1 to 6 of the teardown. Every step can be repeated, by this process or by another.
// Step 7, releasing the quota, belongs to the database and is allowed only after this returns nil.
func (h *Host) Destroy(ctx context.Context, id uuid.UUID, hooks Hooks) error {
	done := func(s model.TeardownStep) error {
		if hooks.Step == nil {
			return nil
		}
		if err := hooks.Step(s); err != nil {
			return &StepError{s, err}
		}
		return nil
	}
	frozen := h.Freeze(ctx, id) == nil
	if frozen {
		if err := done(model.StepStop); err != nil {
			return err
		}
	}
	// Revoke in two places: the link goes down here, and the proxy confirms that the listener is closed.
	if err := errors.Join(SetLink(id, false), h.revoke(ctx, id, hooks.Events)); err != nil {
		return &StepError{model.StepRevoke, err}
	}
	if err := done(model.StepRevoke); err != nil {
		return err
	}
	if hooks.Export != nil {
		hooks.Export(frozen)
		if err := done(model.StepExport); err != nil {
			return err
		}
	}
	if hooks.Observed != nil {
		hooks.Observed(h.Observe(ctx, id))
	}
	if err := h.Kill(ctx, id); err != nil {
		return &StepError{model.StepTerminate, err}
	}
	if err := h.Driver.Destroy(ctx, id); err != nil {
		return &StepError{model.StepTerminate, err}
	}
	if err := done(model.StepTerminate); err != nil {
		return err
	}
	if err := h.wipe(ctx, id); err != nil {
		return &StepError{model.StepWipe, err}
	}
	if err := done(model.StepWipe); err != nil {
		return err
	}
	if left, err := h.Leftovers(ctx, id); err != nil || len(left) > 0 {
		return &StepError{model.StepConfirm, fmt.Errorf("left on the host: %v (%w)", left, errOrMismatch(err))}
	}
	return done(model.StepConfirm)
}

func (h *Host) revoke(ctx context.Context, id uuid.UUID, events func([]model.SecurityEvent)) error {
	ev, err := h.Proxy.Detach(ctx, id.String())
	if errors.Is(err, unix.ECONNREFUSED) || errors.Is(err, unix.ENOENT) {
		return nil // no proxy process means no listener, and a new proxy starts with no attachments
	}
	if err != nil {
		return err
	}
	if events != nil && len(ev) > 0 {
		events(ev)
	}
	return nil
}

func (h *Host) wipe(ctx context.Context, id uuid.UUID) error {
	if err := errors.Join(unmount(h.dir(id, "workspace")), removeLink(id), unmount(h.dir(id, "netns")), h.removeCgroup(id)); err != nil {
		return err
	}
	forgetDrops(ctx, id)
	if m, err := h.ReadMeta(id); err == nil && m.Slot >= 0 {
		if err := os.Remove(h.slotFile(m.Slot)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("free network slot: %w", err)
		}
	}
	if err := os.RemoveAll(h.dir(id)); err != nil {
		return fmt.Errorf("remove sandbox directory: %w", err)
	}
	return nil
}

func unmount(p string) error {
	for {
		err := unix.Unmount(p, unix.UMOUNT_NOFOLLOW)
		switch {
		case err == nil:
			continue // more than one mount on the same path
		case errors.Is(err, unix.EINVAL), errors.Is(err, unix.ENOENT):
			return nil
		default:
			return fmt.Errorf("unmount %s: %w", filepath.Base(p), err)
		}
	}
}

// Leftovers looks again, from scratch, for anything that carries this sandbox's ID.
func (h *Host) Leftovers(ctx context.Context, id uuid.UUID) ([]string, error) {
	var left []string
	for name, p := range map[string]string{"directory": h.dir(id), "cgroup": h.cgroup(id)} {
		if _, err := os.Lstat(p); err == nil {
			left = append(left, name)
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	exists, _, err := linkState(id)
	if err != nil {
		return nil, err
	}
	if exists {
		left = append(left, "link")
	}
	mounts, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	if containsID(string(mounts), id) {
		left = append(left, "mount")
	}
	known, err := h.Driver.List(ctx)
	if err != nil {
		return nil, err
	}
	if slices.Contains(known, id) {
		left = append(left, "container")
	}
	return left, nil
}

// All returns every sandbox ID that has anything on this host.
func (h *Host) All(ctx context.Context) ([]uuid.UUID, error) {
	seen := map[uuid.UUID]bool{}
	for _, dir := range []string{filepath.Join(h.opt.RunDir, "s"), filepath.Join(h.opt.CgroupRoot, cgroupParent)} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, fmt.Errorf("scan %s: %w", filepath.Base(dir), err)
		}
		for _, e := range entries {
			if id, err := uuid.Parse(e.Name()); err == nil && e.IsDir() {
				seen[id] = true
			}
		}
	}
	known, err := h.Driver.List(ctx)
	if err != nil {
		return nil, err
	}
	for _, id := range known {
		seen[id] = true
	}
	out := make([]uuid.UUID, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	return out, nil
}

// Check confirms the host's own protections. Any failure means the host must not take work (R7).
func (h *Host) Check(ctx context.Context) (sandbox.Capabilities, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(h.opt.CgroupRoot, &st); err != nil || st.Type != unix.CGROUP2_SUPER_MAGIC {
		return sandbox.Capabilities{}, fmt.Errorf("%w: cgroup v2", ErrProtectionMissing)
	}
	parent := filepath.Join(h.opt.CgroupRoot, cgroupParent)
	got, err := readCgroup(parent, "cgroup.subtree_control")
	if err != nil {
		return sandbox.Capabilities{}, fmt.Errorf("%w: cgroup delegation: %w", ErrProtectionMissing, err)
	}
	for _, c := range []string{"cpu", "memory", "pids"} {
		if !slices.Contains(splitFields(got), c) {
			return sandbox.Capabilities{}, fmt.Errorf("%w: cgroup controller %s", ErrProtectionMissing, c)
		}
	}
	for _, f := range []string{"cgroup.kill", "cgroup.freeze", "memory.swap.max", "memory.oom.group"} {
		if _, err := os.Stat(filepath.Join(parent, f)); err != nil {
			return sandbox.Capabilities{}, fmt.Errorf("%w: %s", ErrProtectionMissing, f)
		}
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, "/", &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS})
	if err != nil {
		return sandbox.Capabilities{}, fmt.Errorf("%w: openat2", ErrProtectionMissing)
	}
	_ = unix.Close(fd)
	if err := VerifyNetwork(ctx); err != nil {
		return sandbox.Capabilities{}, err
	}
	return h.Driver.Check(ctx)
}
