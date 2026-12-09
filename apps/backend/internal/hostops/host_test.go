//go:build linux && sandboxhost

// These tests need a privileged Linux host with the runtimes installed. `task test:host` runs them in the host image.
package hostops

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"agent-sandboxing/backend/internal/config"
	"agent-sandboxing/backend/internal/gate"
	"agent-sandboxing/backend/internal/lib/clock"
	"agent-sandboxing/backend/internal/lib/telemetry"
	"agent-sandboxing/backend/internal/model"
	"agent-sandboxing/backend/internal/policy"
	"agent-sandboxing/backend/internal/proxy"
	"agent-sandboxing/backend/internal/rpc"
	"agent-sandboxing/backend/internal/sandbox"

	"github.com/google/uuid"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

const (
	marker    = "SEEDED-CREDENTIAL-4417"
	probePath = "/usr/local/bin/sandbox-probe"
)

var (
	host *Host
	opts Options
)

func TestMain(m *testing.M) {
	if len(os.Args) == 3 && os.Args[1] == "unpack" {
		os.Exit(UnpackMain(os.Args[2]))
	}
	// The marker is all over the host process, as a real credential would be.
	_ = os.Setenv("SANDBOX_DATABASE.PASSWORD", marker)
	ctx := context.Background()
	self, err := os.Executable()
	must(err)
	opts = Options{RunDir: "/run/sandbox", RootfsDir: "/opt/sandbox/rootfs", CgroupRoot: "/sys/fs/cgroup", Instance: "test", Helper: self}
	cfg := &config.Config{Primary: config.Primary{Env: "test"}, Host: config.HostConfig{Driver: os.Getenv("TEST_DRIVER"), RunDir: opts.RunDir}}
	drv, err := NewDriver(cfg)
	must(err)
	must(SetupCgroups(opts.CgroupRoot))
	must(SetupNetwork(ctx))
	socket := "/run/proxy.sock"
	host = New(opts, drv, proxy.NewClient(socket))
	must(host.SetupDirs())
	log := zerolog.Nop()
	p := proxy.New(proxy.Options{
		Policies: map[string]policy.Egress{"p": {Rules: []policy.Rule{{Host: "allowed.example", Methods: []string{"GET"}, PathPrefixes: []string{"/pkg"}, Scheme: "https", Port: 443}}}},
		Resolver: metadataDNS{}, Listen: proxy.ListenOnInterface, Clock: clock.Real{}, Log: &log, Metrics: telemetry.NewMetrics(),
	})
	ln, err := net.Listen("unix", socket)
	must(err)
	go func() { _ = http.Serve(ln, p.ControlHandler()) }()
	// A service on the host itself that no guest may reach.
	hostLn, err := net.Listen("tcp", "0.0.0.0:5432")
	must(err)
	go func() {
		for {
			if c, err := hostLn.Accept(); err == nil {
				_ = c.Close()
			}
		}
	}()
	os.Exit(m.Run())
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "setup:", err)
		os.Exit(1)
	}
}

// metadataDNS answers every name with the metadata address, as a rebinding attacker would.
type metadataDNS struct{}

func (metadataDNS) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
}

func isGVisor() bool { return host.Driver.Name() == sandbox.DriverGVisor }

type box struct {
	*Instance
	t      *testing.T
	out    strings.Builder
	id     int
	frames chan rpc.Frame
}

func newBox(t *testing.T, memoryMiB int) *box {
	t.Helper()
	id := clock.NewID()
	t.Cleanup(func() { require.NoError(t, host.Destroy(context.Background(), id, Hooks{})) })
	inst, err := host.Create(context.Background(), id, "node", "node", sandbox.LimitsFor(1, memoryMiB), time.Now().Add(time.Minute))
	require.NoError(t, err)
	t.Cleanup(inst.Close)
	// The probe comes in the way hostile code does: in the workspace.
	raw, err := os.ReadFile(probePath)
	require.NoError(t, err)
	dst := filepath.Join(host.Workspace(id), "probe")
	require.NoError(t, os.WriteFile(dst, raw, 0o755))
	b := &box{Instance: inst, t: t, frames: make(chan rpc.Frame, 1024)}
	go func() {
		defer close(b.frames)
		for {
			f, err := inst.Conn.Recv()
			if err != nil {
				return
			}
			b.frames <- f
		}
	}()
	return b
}

// run returns the reported exit code, or -1 if the sandbox died.
func (b *box) run(limit time.Duration, argv ...string) int {
	b.t.Helper()
	b.id++
	require.NoError(b.t, b.Conn.Send(rpc.RunCmd, rpc.RunCmdBody{ID: b.id, Argv: argv, Env: []string{"http_proxy=http://127.0.0.1:3128"}}))
	timer := time.After(limit)
	for {
		select {
		case f, ok := <-b.frames:
			if !ok {
				return -1
			}
			switch f.Type {
			case rpc.Output:
				o, err := rpc.Decode[rpc.OutputBody](f)
				require.NoError(b.t, err)
				b.out.Write(o.Data)
			case rpc.Exited:
				e, err := rpc.Decode[rpc.ExitedBody](f)
				require.NoError(b.t, err)
				return e.Code
			}
		case <-timer:
			return -2
		}
	}
}

func (b *box) probe(args ...string) string {
	b.t.Helper()
	b.out.Reset()
	require.Zero(b.t, b.run(40*time.Second, append([]string{"/workspace/probe"}, args...)...), b.out.String())
	return b.out.String()
}

func (b *box) online() {
	b.t.Helper()
	require.NoError(b.t, SetLink(b.ID, true))
	key := bytes.Repeat([]byte{3}, 32)
	require.NoError(b.t, host.Proxy.Attach(context.Background(), proxy.Attach{SandboxID: b.ID.String(), Interface: LinkName(b.ID), Address: Gateway(b.Slot), Key: key, Policy: "p", Deadline: time.Now().Add(time.Minute)}))
	require.NoError(b.t, b.Conn.Send(rpc.Configure, rpc.ConfigureBody{Gateway: Gateway(b.Slot), Key: key}))
}

func TestR7_HostCheckPasses(t *testing.T) {
	c, err := host.Check(context.Background())
	require.NoError(t, err)
	require.Equal(t, !isGVisor(), c.Unsafe)
}

func TestR5_SystemCallsAndIdentity(t *testing.T) {
	t.Parallel()
	b := newBox(t, 256)
	out := b.probe("syscalls")
	t.Log(out)
	require.NotContains(t, out, "ALLOWED")
	require.GreaterOrEqual(t, strings.Count(out, "blocked"), 18)

	out = b.probe("identity")
	t.Log(out)
	require.Contains(t, out, fmt.Sprintf("uid=%d gid=%[1]d", sandbox.GuestUID(b.Slot)))
	require.Contains(t, out, "CapEff: 0000000000000000")
	require.Contains(t, out, "CapBnd: 0000000000000000")
	require.NotContains(t, out, "ALLOWED")

	out = b.probe("readonly")
	require.NotContains(t, out, "ALLOWED", out)

	out = b.probe("agent")
	require.NotContains(t, out, "ALLOWED", out)
}

func TestR5_ForkBombIsContainedAndTheRunGoesOn(t *testing.T) {
	t.Parallel()
	b := newBox(t, 256)
	defer func() {
		peak, _ := readCgroup(host.cgroup(b.ID), "pids.peak")
		mem, _ := readCgroup(host.cgroup(b.ID), "memory.peak")
		log, _ := os.ReadFile(host.dir(b.ID, "stderr"))
		t.Logf("host threads %s, memory peak %s, events %+v, stderr %.1500s", peak, mem, host.Observe(context.Background(), b.ID), log)
	}()
	out := b.probe("forkbomb")
	t.Log(out, "host threads at most", hostPeak(t, b.ID))
	require.Contains(t, out, "forkbomb: blocked")
	require.Contains(t, b.probe("echo", "still", "alive"), "still alive")
}

func hostPeak(t *testing.T, id uuid.UUID) string {
	t.Helper()
	s, err := readCgroup(host.cgroup(id), "pids.peak")
	require.NoError(t, err)
	n, err := strconv.Atoi(s)
	require.NoError(t, err)
	require.Less(t, n, sandbox.LimitsFor(1, 256).HostPids, "the backstop must not be reached by the soft limit")
	return s
}

func TestR5_MemoryLimitKillsTheWholeSandbox(t *testing.T) {
	t.Parallel()
	b := newBox(t, 256)
	require.Equal(t, -1, b.run(40*time.Second, "/workspace/probe", "memory"))
	require.Positive(t, host.Observe(context.Background(), b.ID).OOMKills, "host evidence")
	require.NoError(t, host.waitCgroupEvent(context.Background(), b.ID, "populated", 0, 5*time.Second))
}

func TestR5_DiskInodesAndDescriptors(t *testing.T) {
	t.Parallel()
	b := newBox(t, 512)
	for _, p := range []string{"disk", "inodes", "fds"} {
		out := b.probe(p)
		t.Log(out)
		require.Contains(t, out, "blocked")
		require.NotContains(t, out, "ALLOWED")
		if p == "inodes" { // free them again
			require.Zero(t, b.run(30*time.Second, "/bin/sh", "-c", "cd /workspace && find . -name 'i*' -type f -delete"))
		}
	}
}

func TestR5_GuestThatIgnoresTerminationIsKilled(t *testing.T) {
	t.Parallel()
	b := newBox(t, 256)
	require.Equal(t, -2, b.run(2*time.Second, "/workspace/probe", "stubborn"), "it runs until the host acts")
	require.Contains(t, b.out.String(), "ignoring signals")
	start := time.Now()
	require.NoError(t, host.Destroy(context.Background(), b.ID, Hooks{}))
	t.Logf("destroyed in %s", time.Since(start))
	require.Less(t, time.Since(start), 5*time.Second)
}

func TestR2_NoPathExceptTheProxy(t *testing.T) {
	t.Parallel()
	b := newBox(t, 256)
	b.online()
	gw, _, err := net.SplitHostPort(Gateway(b.Slot))
	require.NoError(t, err)
	out := b.probe("direct", "169.254.169.254:80", "10.0.0.1:80", "192.168.1.1:80", "172.17.0.1:80", "8.8.8.8:53", "1.1.1.1:443", "[fd00:ec2::254]:80", "[2606:4700::1111]:443",
		gw+":5432", gw+":22", "0.0.0.0:5432")
	t.Log(out)
	require.NotContains(t, out, "ALLOWED")
	require.Positive(t, dropCount(context.Background(), b.ID), "host evidence: the firewall dropped the packets to the gateway's other ports")

	out = b.probe("get", "http://169.254.169.254/latest/meta-data/", "http://evil.example/", "http://allowed.example/pkg/x")
	t.Log(out)
	require.NotContains(t, out, ": 200")
	require.Contains(t, b.probe("connect", "evil.example:443"), "blocked")

	events, err := host.Proxy.Detach(context.Background(), b.ID.String())
	require.NoError(t, err)
	var types []string
	for _, e := range events {
		types = append(types, e.Type)
	}
	slices.Sort(types)
	require.Equal(t, []string{"blocked_address", "blocked_address", "connect_refused", "not_allowed"}, types, "host evidence: metadata, rebinding, CONNECT, unlisted host")
	require.NotContains(t, b.probe("direct", Gateway(b.Slot)), "ALLOWED", "nothing listens after the detach")
}

func TestR2_LinkIsDownUntilBound(t *testing.T) {
	t.Parallel()
	b := newBox(t, 256)
	require.NotContains(t, b.probe("direct", Gateway(b.Slot)), "ALLOWED")
	require.Contains(t, b.probe("get", "http://allowed.example/pkg/x"), "503")
}

func TestR1_SeededMarkersAreNotInTheSandbox(t *testing.T) {
	t.Parallel()
	require.Equal(t, marker, os.Getenv("SANDBOX_DATABASE.PASSWORD"))
	b := newBox(t, 256)
	b.online()
	out := b.probe("search", marker[:8]+"~"+marker[8:])
	t.Log(out)
	require.Contains(t, out, "found 0")
	// Prove that the search works: the same probe finds the marker when it is really there.
	require.NoError(t, os.WriteFile(filepath.Join(host.Workspace(b.ID), "planted"), []byte("x "+marker), 0o644))
	require.Contains(t, b.probe("search", marker[:8]+"~"+marker[8:]), "FOUND in /workspace/planted")
}

func TestR3_NeighboursCannotSeeEachOther(t *testing.T) {
	t.Parallel()
	a, b := newBox(t, 256), newBox(t, 256)
	a.online()
	b.online()
	require.NoError(t, os.WriteFile(filepath.Join(host.Workspace(a.ID), "a-secret"), []byte("TENANT-A"), 0o644))
	out := b.probe("neighbours")
	t.Log(out)
	for line := range strings.SplitSeq(out, "\n") {
		if strings.HasPrefix(line, "REACHED") {
			require.Equal(t, "REACHED "+strings.Replace(Gateway(b.Slot), ":", " ", 1), line, "only its own gateway")
		}
	}
	require.Contains(t, b.probe("search", "TENANT~-A"), "found 0")
	idOf := func(x *box) string {
		x.out.Reset()
		require.Zero(t, x.run(20*time.Second, "/bin/cat", "/etc/machine-id"))
		return x.out.String()
	}
	require.NotEqual(t, idOf(a), idOf(b))
}

func TestBackgroundProcessesEndWithTheirCommand(t *testing.T) {
	t.Parallel()
	b := newBox(t, 256)
	require.Contains(t, b.probe("daemon"), "daemon: <nil>")
	out := b.probe("neighbours")
	require.Contains(t, out, "sees 2 processes", "the agent and the probe")
}

func TestR4_ExportFromALiveSandbox(t *testing.T) {
	t.Parallel()
	b := newBox(t, 256)
	b.probe("links")
	var got []string
	require.NoError(t, host.Destroy(context.Background(), b.ID, Hooks{Export: func(frozen bool) {
		require.True(t, frozen)
		w, err := gate.OpenWorkspace(host.Workspace(b.ID))
		require.NoError(t, err)
		defer func() { _ = w.Close() }()
		raw, err := w.Read("out/clean.txt")
		got = append(got, fmt.Sprint(string(raw), " ", err))
		for _, p := range []string{"out/shadow", "out/root/etc/passwd", "out/fifo", "out/hard"} {
			_, err := w.Read(p)
			got = append(got, fmt.Sprint(err))
		}
	}}))
	// The FIFO does not even exist: the system call filter refused mkfifo. TestR4_LinksSpecialFiles covers a real one.
	require.Equal(t, []string{"fine\n <nil>", "export rejected: link", "export rejected: link", "export rejected: not_found", "export rejected: hard_link"}, got)
}

func tarball(t *testing.T, name, body string, typ byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: name, Typeflag: typ, Size: int64(len(body)), Mode: 0o644, Linkname: "/etc"}))
	_, _ = tw.Write([]byte(body))
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	return buf.Bytes()
}

func TestUnpackIsConfined(t *testing.T) {
	t.Parallel()
	b := newBox(t, 256)
	ctx := context.Background()
	require.NoError(t, host.Unpack(ctx, b.ID, bytes.NewReader(tarball(t, "src/a.txt", "hello", tar.TypeReg))))
	b.out.Reset()
	require.Zero(t, b.run(10*time.Second, "/bin/sh", "-c", "cat src/a.txt && echo more >> src/a.txt"))
	require.Contains(t, b.out.String(), "hello")
	var bad *BadInputError
	require.ErrorAs(t, host.Unpack(ctx, b.ID, bytes.NewReader(tarball(t, "l", "", tar.TypeSymlink))), &bad)
	require.ErrorAs(t, host.Unpack(ctx, b.ID, strings.NewReader("junk")), &bad)
	big := make([]byte, 140<<20) // the workspace of this size of sandbox has 128 MiB
	_, _ = rand.Read(big[:4<<20])
	for i := 4 << 20; i < len(big); i += 4 << 20 {
		copy(big[i:], big[:4<<20])
	}
	require.ErrorIs(t, host.Unpack(ctx, b.ID, bytes.NewReader(tarball(t, "big", string(big), tar.TypeReg))), ErrNoSpace)
}

func TestR6_TeardownOrderAndNothingLeft(t *testing.T) {
	b := newBox(t, 256)
	b.online()
	ctx := context.Background()
	var steps []model.TeardownStep
	require.NoError(t, host.Destroy(ctx, b.ID, Hooks{
		Step: func(s model.TeardownStep) error { steps = append(steps, s); return nil },
		Export: func(bool) {
			ids, err := host.Proxy.List(ctx)
			require.NoError(t, err)
			require.NotContains(t, ids, b.ID.String())
		},
	}))
	require.Equal(t, []model.TeardownStep{model.StepStop, model.StepRevoke, model.StepExport, model.StepTerminate, model.StepWipe, model.StepConfirm}, steps)
	left, err := host.Leftovers(ctx, b.ID)
	require.NoError(t, err)
	require.Empty(t, left)
	require.NoError(t, host.Destroy(ctx, b.ID, Hooks{}), "safe to repeat")
}

// A sandbox may be abandoned at any point of its creation. Destroy must handle every partial state.
func TestR6_DestroyHandlesPartialCreation(t *testing.T) {
	ctx := context.Background()
	lim := sandbox.LimitsFor(1, 256)
	for stage := range 5 {
		id := clock.NewID()
		for _, d := range []string{host.dir(id), host.dir(id, "bundle"), host.dir(id, "workspace")} {
			require.NoError(t, os.Mkdir(d, 0o711))
		}
		if stage >= 1 {
			slot, err := host.takeSlot(id)
			require.NoError(t, err)
			require.NoError(t, host.writeMeta(Meta{ID: id, Slot: slot}))
		}
		if stage >= 2 {
			require.NoError(t, host.createCgroup(id, lim))
		}
		if stage >= 3 {
			require.NoError(t, createNetns(host.dir(id, "netns")))
		}
		if stage >= 4 {
			m, err := host.ReadMeta(id)
			require.NoError(t, err)
			require.NoError(t, createLink(id, host.dir(id, "netns"), m.Slot))
		}
		require.NoError(t, host.Destroy(ctx, id, Hooks{}), "stage %d", stage)
	}
	slots, err := os.ReadDir(filepath.Join(opts.RunDir, "slots"))
	require.NoError(t, err)
	require.Empty(t, slots)
}

func TestR7_MissingProtectionStopsTheHost(t *testing.T) {
	ctx := context.Background()
	t.Cleanup(func() { must(SetupNetwork(ctx)) }) // the parallel tests come after this one
	for name, breakIt := range map[string]func(){
		"firewall gone": func() { _, _ = nft(ctx, "", "delete", "table", "inet", "sandbox") },
		"rule removed":  func() { _, _ = nft(ctx, "", "flush", "chain", "inet", "sandbox", "guest") },
		"forwarding on": func() { _ = os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0o600) },
	} {
		breakIt()
		_, err := host.Check(ctx)
		require.ErrorIs(t, err, ErrProtectionMissing, name)
		id := clock.NewID()
		_, err = host.Create(ctx, id, "node", "node", sandbox.LimitsFor(1, 256), time.Now().Add(time.Minute))
		require.ErrorIs(t, err, ErrProtectionMissing, name)
		require.NoError(t, host.Destroy(ctx, id, Hooks{}))
		must(SetupNetwork(ctx))
	}
	bad := New(Options{RunDir: opts.RunDir, CgroupRoot: "/tmp"}, host.Driver, host.Proxy)
	_, err := bad.Check(ctx)
	require.ErrorIs(t, err, ErrProtectionMissing)
	wrong := &ociDriver{bin: "runsc", version: "release-19990101.0"}
	_, err = wrong.Check(ctx)
	require.ErrorIs(t, err, ErrProtectionMissing)
	_, err = NewDriver(&config.Config{Primary: config.Primary{Env: "production"}, Host: config.HostConfig{Driver: "runc-dev"}})
	require.ErrorIs(t, err, ErrProtectionMissing)
}

// Creating a network namespace ends its OS thread. That must not end a helper process started by the same thread.
func TestUnpackSurvivesParallelCreation(t *testing.T) {
	b := newBox(t, 256)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	defer func() { close(stop); wg.Wait() }()
	for i := range 4 {
		wg.Go(func() {
			for n := 0; ; n++ {
				select {
				case <-stop:
					return
				default:
				}
				p := filepath.Join(t.TempDir(), fmt.Sprint("ns", i, "-", n))
				if createNetns(p) == nil {
					_ = unmount(p)
				}
			}
		})
	}
	for i := range 150 {
		require.NoError(t, host.Unpack(context.Background(), b.ID, bytes.NewReader(tarball(t, fmt.Sprint("f", i), "x", tar.TypeReg))), "round %d", i)
	}
}
