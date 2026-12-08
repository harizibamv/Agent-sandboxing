// Package guest is the agent inside the sandbox.
//
// It runs as the same user as the hostile code, because dropping every capability also removes the ability
// to change user. So assume it can be taken over. That gives an attacker nothing except the ability to lie
// about output and exit codes, which the host never trusts.
package guest

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"agent-sandboxing/backend/internal/rpc"

	"golang.org/x/sys/unix"
)

const (
	// ExecArg makes the binary lower its own limits and then become the command.
	ExecArg = "exec"
	// ExitCannotRun is the shell's convention for a command that could not be started.
	ExitCannotRun = 127

	// reservedProcs is what commands leave free, so that a fork bomb cannot starve the agent.
	reservedProcs = 24
	drainTimeout  = 2 * time.Second
)

// Exec lowers the process limit and replaces this process with argv.
func Exec(argv []string) error {
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NPROC, &lim); err != nil {
		return fmt.Errorf("read process limit: %w", err)
	}
	if lim.Cur > reservedProcs {
		lim.Cur -= reservedProcs
	}
	lim.Max = lim.Cur
	if err := unix.Setrlimit(unix.RLIMIT_NPROC, &lim); err != nil {
		return fmt.Errorf("set process limit: %w", err)
	}
	bin, err := exec.LookPath(argv[0])
	if err != nil && !errors.Is(err, exec.ErrDot) {
		return err
	}
	return unix.Exec(bin, argv, os.Environ()) //nolint:gosec // running the requested command is the purpose
}

type agent struct {
	conn *rpc.Conn
	fwd  *forwarder

	mu      sync.Mutex
	pid     int
	current int
	exited  chan syscall.WaitStatus
}

// Run serves the channel until the host closes it.
func Run(in io.Reader, out io.Writer) error {
	// Stops other processes of this user from reading the agent's memory and descriptors.
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("set non-dumpable: %w", err)
	}
	key := make([]byte, rpc.KeySize)
	if _, err := io.ReadFull(in, key); err != nil {
		return fmt.Errorf("read session key: %w", err)
	}
	fwd, err := newForwarder()
	if err != nil {
		return err
	}
	a := &agent{conn: rpc.NewGuest(in, out, key), fwd: fwd}
	go a.reapLoop()
	if err := a.conn.Send(rpc.Hello, rpc.HelloBody{Version: rpc.Version}); err != nil {
		return err
	}
	for {
		f, err := a.conn.Recv()
		if err != nil {
			killAll()
			return err
		}
		if err := a.handle(f); err != nil {
			return err
		}
	}
}

func (a *agent) handle(f rpc.Frame) error {
	switch f.Type { //nolint:exhaustive // Recv accepts only host messages
	case rpc.RunCmd:
		b, err := rpc.Decode[rpc.RunCmdBody](f)
		if err != nil {
			return err
		}
		go a.run(b)
	case rpc.Configure:
		b, err := rpc.Decode[rpc.ConfigureBody](f)
		if err != nil {
			return err
		}
		a.fwd.configure(b.Gateway, b.Key)
	case rpc.Stop:
		killAll()
	case rpc.Status:
		return a.conn.Send(rpc.StatusReply, rpc.StatusReplyBody{Configured: a.fwd.configured()})
	}
	return nil
}

// killAll ends every process except this one. The kernel leaves the caller and PID 1 out.
func killAll() { _ = unix.Kill(-1, unix.SIGKILL) }

func (a *agent) run(b rpc.RunCmdBody) {
	code, err := a.runCommand(b)
	out := rpc.ExitedBody{ID: b.ID, Code: code}
	if err != nil {
		out.Error = err.Error()
	}
	_ = a.conn.Send(rpc.Exited, out)
}

func (a *agent) runCommand(b rpc.RunCmdBody) (int, error) {
	null, err := os.Open(os.DevNull)
	if err != nil {
		return ExitCannotRun, err
	}
	defer func() { _ = null.Close() }()
	var wg sync.WaitGroup
	files := []*os.File{null}
	var readers []*os.File
	for _, stream := range []string{"stdout", "stderr"} {
		r, w, err := os.Pipe()
		if err != nil {
			return ExitCannotRun, err
		}
		files, readers = append(files, w), append(readers, r)
		wg.Go(func() { a.pump(b.ID, stream, r) })
	}
	exited := make(chan syscall.WaitStatus, 1)
	argv := append([]string{"/proc/self/exe", ExecArg}, b.Argv...)
	a.mu.Lock() // the reaper cannot miss a process that ends at once
	p, err := os.StartProcess("/proc/self/exe", argv, &os.ProcAttr{Dir: "/workspace", Env: append(os.Environ(), b.Env...), Files: files, Sys: &syscall.SysProcAttr{Setsid: true}})
	if err == nil {
		a.pid, a.exited = p.Pid, exited
	}
	a.mu.Unlock()
	for _, w := range files[1:] {
		_ = w.Close()
	}
	if err != nil {
		wg.Wait()
		return ExitCannotRun, err
	}
	if err := a.conn.Send(rpc.Started, rpc.StartedBody{ID: b.ID}); err != nil {
		return ExitCannotRun, err
	}
	st := <-exited
	killAll() // background processes must not live into the next step
	drained := make(chan struct{})
	go func() { wg.Wait(); close(drained) }()
	select {
	case <-drained:
	case <-time.After(drainTimeout):
		for _, r := range readers {
			_ = r.Close()
		}
	}
	if st.Signaled() {
		return 128 + int(st.Signal()), nil
	}
	return st.ExitStatus(), nil
}

func (a *agent) pump(id int, stream string, r *os.File) {
	defer func() { _ = r.Close() }()
	buf := make([]byte, rpc.MaxData)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			if a.conn.Send(rpc.Output, rpc.OutputBody{ID: id, Stream: stream, Data: buf[:n]}) != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// reapLoop collects every child, also orphans, because zombies count against the process limit.
func (a *agent) reapLoop() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, unix.SIGCHLD)
	tick := time.NewTicker(time.Second) // in case signals were merged
	for {
		select {
		case <-ch:
		case <-tick.C:
		}
		a.reap()
	}
}

func (a *agent) reap() {
	a.mu.Lock()
	defer a.mu.Unlock()
	for {
		var st syscall.WaitStatus
		pid, err := syscall.Wait4(-1, &st, syscall.WNOHANG, nil)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil || pid <= 0 {
			return
		}
		if pid == a.pid {
			a.pid = 0
			a.exited <- st
		}
	}
}
