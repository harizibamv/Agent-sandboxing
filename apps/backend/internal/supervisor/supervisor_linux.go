// Package supervisor prepares the sandbox host and keeps its three processes running: proxy, hostd and reaper. They are
// separate so that one can fail, or be taken over, without the others.
package supervisor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"agent-sandboxing/backend/internal/config"
	"agent-sandboxing/backend/internal/hostops"

	"github.com/rs/zerolog"
)

const (
	// ProxyUID has no rights on the host. It owns the control socket and the credential file.
	ProxyUID = 64100

	firstBackoff = 100 * time.Millisecond
	maxBackoff   = 5 * time.Second
	stableAfter  = 30 * time.Second

	hostdGrace = 45 * time.Second
	otherGrace = 5 * time.Second
)

type child struct {
	name  string
	env   []string
	uid   uint32
	grace time.Duration
}

// Run blocks until ctx ends and every child has stopped.
func Run(ctx context.Context, cfg *config.Config, h *hostops.Host, log *zerolog.Logger) error {
	if os.Geteuid() != 0 {
		return errors.New("the sandbox host must run as root")
	}
	if err := errors.Join(hostops.SetupCgroups(cfg.Host.CgroupRoot), h.SetupDirs(), hostops.SetupNetwork(ctx), setupProxy(cfg)); err != nil {
		return fmt.Errorf("%w: %w", hostops.ErrProtectionMissing, err)
	}
	proxyCtx, stopProxy := context.WithCancel(context.WithoutCancel(ctx))
	defer stopProxy()
	port, err := strconv.Atoi(cfg.Server.MetricsPort)
	if err != nil {
		return fmt.Errorf("metrics port: %w", err)
	}
	metrics := func(offset int) string { return "SANDBOX_SERVER.METRICS_PORT=" + strconv.Itoa(port+offset) }

	var others sync.WaitGroup
	others.Go(func() {
		keep(proxyCtx, child{name: "proxy", uid: ProxyUID, grace: otherGrace, env: append(proxyEnv(cfg), metrics(1))}, cfg, log)
	})
	others.Go(func() {
		keep(proxyCtx, child{name: "reaper", grace: otherGrace, env: append(serviceEnv(), metrics(2))}, cfg, log)
	})
	// hostd stops first: it needs the proxy to end its runs in the right order.
	keep(ctx, child{name: "hostd", grace: hostdGrace, env: append(serviceEnv(), metrics(0))}, cfg, log)
	stopProxy()
	others.Wait()
	return nil
}

// keep starts the child again whenever it ends. The next one starts only after the last one is gone.
func keep(ctx context.Context, c child, cfg *config.Config, log *zerolog.Logger) {
	backoff := firstBackoff
	for ctx.Err() == nil {
		start := time.Now()
		err := runChild(ctx, c, cfg)
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) > stableAfter {
			backoff = firstBackoff
		}
		log.Error().Err(err).Str("process", c.name).Dur("restart_in", backoff).Msg("process ended; starting it again")
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, maxBackoff)
	}
}

func runChild(ctx context.Context, c child, cfg *config.Config) error {
	self, err := os.Executable()
	if err != nil {
		return fmt.Errorf("find own binary: %w", err)
	}
	cmd := exec.CommandContext(ctx, self, c.name) //nolint:gosec // fixed names
	cmd.Env = c.env
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if c.uid != 0 {
		cmd.SysProcAttr.Credential = &syscall.Credential{Uid: c.uid, Gid: c.uid}
	}
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = c.grace
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %s: %w", c.name, err)
	}
	_ = os.WriteFile(filepath.Join(cfg.Host.RunDir, c.name+".pid"), []byte(strconv.Itoa(cmd.Process.Pid)), 0o600)
	return cmd.Wait()
}

func serviceEnv() []string {
	var out []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "SANDBOX_PROXY.CREDENTIAL_FILE=") {
			out = append(out, kv)
		}
	}
	return out
}

// proxyEnv lists what the proxy may know. Database and Redis settings are not in it.
func proxyEnv(cfg *config.Config) []string {
	return []string{
		"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
		"SANDBOX_PRIMARY.ENV=" + cfg.Primary.Env, "SANDBOX_PRIMARY.LOG_LEVEL=" + cfg.Primary.LogLevel,
		"SANDBOX_POLICY.FILE=" + cfg.Policy.File, "SANDBOX_PROXY.SOCKET=" + cfg.Proxy.Socket,
		"SANDBOX_PROXY.CREDENTIAL_FILE=" + credentialCopy(cfg), "SANDBOX_PROXY.EXTRA_CA_FILE=" + cfg.Proxy.ExtraCAFile,
	}
}

func credentialCopy(cfg *config.Config) string {
	return filepath.Join(filepath.Dir(cfg.Proxy.Socket), "credentials.json")
}

// setupProxy makes a directory that only the proxy's user and root can enter, and puts the credentials in it.
func setupProxy(cfg *config.Config) error {
	dir := filepath.Dir(cfg.Proxy.Socket)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create proxy directory: %w", err)
	}
	raw := []byte("{}")
	if cfg.Proxy.CredentialFile != "" {
		var err error
		if raw, err = os.ReadFile(cfg.Proxy.CredentialFile); err != nil {
			return fmt.Errorf("read credentials: %w", err)
		}
	}
	dst := credentialCopy(cfg)
	_ = os.Remove(dst)
	if err := os.WriteFile(dst, raw, 0o400); err != nil { //nolint:gosec // operator-set directory, fixed name
		return fmt.Errorf("write credentials: %w", err)
	}
	return errors.Join(os.Chown(dst, ProxyUID, ProxyUID), os.Chown(dir, ProxyUID, ProxyUID), os.Chmod(dir, 0o700)) //nolint:gosec // a directory
}
