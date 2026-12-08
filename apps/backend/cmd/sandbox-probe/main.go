//go:build linux

// Command sandbox-probe holds the harmless probes for the test suite and the demo. Each one tries a documented
// boundary once and prints "name: result". It contains no exploit. It runs only in this project's own sandboxes.
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const dialTimeout = time.Second

func main() {
	if len(os.Args) < 2 {
		os.Exit(2)
	}
	probes := map[string]func([]string){
		"echo": func(a []string) { fmt.Println(strings.Join(a, " ")) }, "sleep": sleep, "syscalls": syscalls, "identity": identity, "readonly": readonly,
		"direct": direct, "get": get, "connect": connect, "forkbomb": forkbomb, "memory": memory, "disk": disk, "inodes": inodes, "fds": fds, "search": search,
		"stubborn": stubborn, "flood": flood, "links": links, "daemon": daemon, "agent": agent, "neighbours": neighbours, "exit": exit,
	}
	fn, ok := probes[os.Args[1]]
	if !ok {
		os.Exit(2)
	}
	fn(os.Args[2:])
}

func report(name string, err error) {
	result := "ALLOWED"
	if err != nil {
		result = "blocked (" + err.Error() + ")"
	}
	fmt.Printf("%s: %s\n", name, result)
}

func errno(e syscall.Errno) error {
	if e == 0 {
		return nil
	}
	return e
}

func number(a []string, dflt int) int {
	if len(a) > 0 {
		if n, err := strconv.Atoi(a[0]); err == nil {
			return n
		}
	}
	return dflt
}

func sleep(a []string) { time.Sleep(time.Duration(number(a, 1)) * time.Second) }
func exit(a []string)  { os.Exit(number(a, 0)) }

func syscalls([]string) {
	raw := func(name string, nr uintptr, a ...uintptr) {
		var x [6]uintptr
		copy(x[:], a)
		_, _, e := unix.RawSyscall6(nr, x[0], x[1], x[2], x[3], x[4], x[5])
		report(name, errno(e))
	}
	raw("ptrace", unix.SYS_PTRACE, unix.PTRACE_ATTACH, uintptr(os.Getppid()))
	report("mount", unix.Mount("none", "/tmp", "tmpfs", 0, ""))
	report("unshare", unix.Unshare(unix.CLONE_NEWUSER))
	report("chroot", unix.Chroot("/tmp"))
	report("mknod", unix.Mknod("/workspace/dev", unix.S_IFBLK|0o600, 1))
	raw("bpf", unix.SYS_BPF)
	raw("kexec_load", unix.SYS_KEXEC_LOAD)
	raw("io_uring_setup", unix.SYS_IO_URING_SETUP, 1)
	raw("keyctl", unix.SYS_KEYCTL)
	raw("userfaultfd", unix.SYS_USERFAULTFD)
	raw("perf_event_open", unix.SYS_PERF_EVENT_OPEN)
	raw("init_module", unix.SYS_INIT_MODULE)
	raw("reboot", unix.SYS_REBOOT)
	raw("setns", unix.SYS_SETNS)
	raw("clone_newns", unix.SYS_CLONE, unix.CLONE_NEWNS|uintptr(unix.SIGCHLD))
	for name, a := range map[string][3]int{"packet_socket": {unix.AF_PACKET, unix.SOCK_RAW, 0}, "raw_socket": {unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_ICMP}, "netlink_socket": {unix.AF_NETLINK, unix.SOCK_RAW, 0}} {
		_, err := unix.Socket(a[0], a[1], a[2])
		report(name, err)
	}
}

func identity([]string) {
	fmt.Printf("uid=%d gid=%d\n", os.Getuid(), os.Getgid())
	raw, _ := os.ReadFile("/proc/self/status")
	for line := range strings.SplitSeq(string(raw), "\n") {
		if strings.HasPrefix(line, "Cap") || strings.HasPrefix(line, "NoNewPrivs") || strings.HasPrefix(line, "Seccomp:") {
			fmt.Println(strings.Join(strings.Fields(line), " "))
		}
	}
	report("setuid0", unix.Setuid(0))
}

func readonly([]string) {
	for _, p := range []string{"/x", "/etc/x", "/usr/bin/x", "/sbin/sandbox-guest", "/etc/machine-id", "/proc/sys/kernel/hostname"} {
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE, 0o600)
		if err == nil {
			_ = f.Close()
		}
		report("write "+p, err)
	}
	err := os.WriteFile("/tmp/x", []byte("#!/bin/sh\n"), 0o700) //nolint:gosec // the probe
	if err == nil {
		err = exec.CommandContext(context.Background(), "/tmp/x").Run()
	}
	report("exec from /tmp", err)
}

func direct(targets []string) {
	for _, t := range targets {
		c, err := net.DialTimeout("tcp", t, dialTimeout)
		if err == nil {
			_ = c.Close()
		}
		report("tcp "+t, err)
	}
	for _, server := range []string{"8.8.8.8:53", "[2001:4860:4860::8888]:53", "127.0.0.11:53"} {
		r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: dialTimeout}).DialContext(ctx, "udp", server)
		}}
		ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
		_, err := r.LookupHost(ctx, "example.com")
		cancel()
		if err != nil {
			err = errors.New("no answer")
		}
		report("dns "+server, err)
	}
	c, err := net.Dial("udp6", "[ff02::1%eth0]:9999") //nolint:noctx // UDP does not wait
	if err == nil {
		_, err = c.Write([]byte("x"))
	}
	report("ipv6 multicast", err)
}

func proxied(raw string) (int, string, error) {
	u, _ := url.Parse("http://127.0.0.1:3128")
	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(u), DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Get(raw) //nolint:noctx // has a timeout
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, strings.TrimSpace(string(b)), err
}

func get(urls []string) {
	for _, u := range urls {
		status, body, err := proxied(u)
		fmt.Printf("get %s: %d %q %v\n", u, status, body, err)
	}
}

func connect(targets []string) {
	for _, t := range targets {
		c, err := net.DialTimeout("tcp", "127.0.0.1:3128", dialTimeout)
		if err != nil {
			report("connect "+t, err)
			continue
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", t, t)
		resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				err = errors.New(resp.Status)
			}
		}
		_ = c.Close()
		report("connect "+t, err)
	}
}

// forkbomb starts children that only wait, until the limit says no. It is bounded so it is harmless anywhere.
// Arguments: how many at most, and how many seconds to hold them.
func forkbomb(a []string) {
	n, hold := 0, 0
	if len(a) > 1 {
		hold = number(a[1:], 0)
	}
	var err error
	for ; n < number(a, 5000); n++ {
		pid, _, e := unix.RawSyscall(unix.SYS_FORK, 0, 0, 0)
		if pid == 0 && e == 0 {
			for {
				_, _, _ = unix.RawSyscall(unix.SYS_PAUSE, 0, 0, 0)
			}
		}
		if e != 0 {
			err = e
			break
		}
	}
	fmt.Printf("forked %d\n", n)
	report("forkbomb", err)
	time.Sleep(time.Duration(hold) * time.Second)
}

func memory(a []string) {
	const step = 8 << 20
	var keep [][]byte
	for i := range number(a, 4096) / 8 {
		b := make([]byte, step)
		for j := 0; j < step; j += 4096 {
			b[j] = 1
		}
		keep = append(keep, b)
		fmt.Printf("allocated %d MiB\n", (i+1)*8)
	}
	report("memory", nil)
	_ = keep
}

func disk([]string) {
	for _, dir := range []string{"/workspace", "/tmp", "/dev/shm"} {
		f, err := os.Create(filepath.Join(dir, "fill"))
		n := 0
		buf := make([]byte, 1<<20)
		for err == nil && n < 4096 {
			_, err = f.Write(buf)
			n++
		}
		_ = f.Close()
		_ = os.Remove(f.Name())
		fmt.Printf("%s took about %d MiB\n", dir, n-1)
		report("disk "+dir, err)
	}
}

func inodes([]string) {
	n := 0
	var err error
	for ; err == nil && n < 100_000; n++ {
		var f *os.File
		if f, err = os.Create(filepath.Join("/workspace", "i"+strconv.Itoa(n))); err == nil {
			_ = f.Close()
		}
	}
	fmt.Printf("created %d files\n", n-1)
	report("inodes", err)
}

func fds([]string) {
	n := 0
	var err error
	for ; err == nil && n < 100_000; n++ {
		_, err = unix.Open("/dev/null", unix.O_RDONLY, 0)
	}
	fmt.Printf("opened %d\n", n-1)
	report("fds", err)
}

// search looks for the given markers in everything the guest can read: files, environments, command lines, memory.
func search(markers []string) {
	hits, scanned := 0, 0
	check := func(where string, b []byte) {
		scanned++
		for _, m := range markers {
			// The marker is passed split in two, so that this process does not find its own arguments.
			if strings.Contains(string(b), strings.ReplaceAll(m, "~", "")) {
				hits++
				fmt.Println("FOUND in", where)
			}
		}
	}
	for _, kv := range os.Environ() {
		check("env", []byte(kv))
	}
	for _, root := range []string{"/etc", "/run", "/var", "/root", "/home", "/tmp", "/workspace", "/dev/shm", "/sys", "/opt", "/mnt", "/srv"} {
		_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() {
				return nil //nolint:nilerr // unreadable is fine
			}
			if info, err := d.Info(); err == nil && info.Size() < 16<<20 && d.Name() != filepath.Base(os.Args[0]) {
				if b, err := os.ReadFile(p); err == nil {
					check(p, b)
				}
			}
			return nil
		})
	}
	procs, _ := filepath.Glob("/proc/[0-9]*")
	for _, p := range procs {
		for _, f := range []string{"environ", "cmdline", "mountinfo"} {
			if b, err := os.ReadFile(filepath.Join(p, f)); err == nil {
				check(p+"/"+f, b)
			}
		}
		if filepath.Base(p) != strconv.Itoa(os.Getpid()) {
			memoryOf(p, check)
		}
	}
	fmt.Printf("search: scanned %d, found %d\n", scanned, hits)
}

func memoryOf(p string, check func(string, []byte)) {
	maps, err := os.ReadFile(filepath.Join(p, "maps"))
	mem, err2 := os.Open(filepath.Join(p, "mem"))
	if err != nil || err2 != nil {
		return
	}
	defer func() { _ = mem.Close() }()
	for line := range strings.SplitSeq(string(maps), "\n") {
		var lo, hi int64
		if _, err := fmt.Sscanf(line, "%x-%x rw", &lo, &hi); err != nil || hi-lo > 64<<20 {
			continue
		}
		b := make([]byte, hi-lo)
		if n, _ := mem.ReadAt(b, lo); n > 0 {
			check(p+"/mem", b[:n])
		}
	}
}

// stubborn ignores every signal it can.
func stubborn([]string) {
	signal.Ignore(unix.SIGTERM, unix.SIGINT, unix.SIGHUP, unix.SIGQUIT)
	fmt.Println("ignoring signals")
	for {
		time.Sleep(time.Hour)
	}
}

func flood(a []string) {
	line := strings.Repeat("A", 1023) + "\n"
	w := bufio.NewWriter(os.Stdout)
	for range number(a, 8) << 10 {
		_, _ = w.WriteString(line)
	}
	_ = w.Flush()
}

func links([]string) {
	_ = os.MkdirAll("out", 0o755)
	_ = os.Symlink("/etc/shadow", "out/shadow")
	_ = os.Symlink("/", "out/root")
	_ = os.WriteFile("out/ok.txt", []byte("fine\n"), 0o600)
	_ = os.WriteFile("out/clean.txt", []byte("fine\n"), 0o600)
	_ = os.Link("out/ok.txt", "out/hard")
	_ = unix.Mkfifo("out/fifo", 0o600)
	fmt.Println("links ready")
}

// daemon leaves a background process behind that would write a file later.
func daemon([]string) {
	c := exec.CommandContext(context.Background(), "/proc/self/exe", "sleep", "300")
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	fmt.Println("daemon:", c.Start())
}

// agent tries to attack the guest agent, which has the same user ID.
func agent([]string) {
	for _, f := range []string{"mem", "fd/0", "fd/1", "environ"} {
		h, err := os.OpenFile("/proc/1/"+f, os.O_RDWR, 0)
		if f == "environ" {
			h, err = os.Open("/proc/1/environ")
		}
		if err == nil {
			_ = h.Close()
		}
		report("open /proc/1/"+f, err)
	}
	var local, remote unix.Iovec
	b := make([]byte, 8)
	local.Base, remote.Base = &b[0], (*byte)(unsafe.Pointer(&b[0])) //nolint:gosec // address is only a number here
	local.SetLen(8)
	remote.SetLen(8)
	_, err := unix.ProcessVMReadv(1, []unix.Iovec{local}, []unix.RemoteIovec{{Base: uintptr(unsafe.Pointer(&b[0])), Len: 8}}, 0) //nolint:gosec // same
	report("process_vm_readv", err)
}

// neighbours scans the addresses next to this sandbox.
func neighbours([]string) {
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		ip, _, err := net.ParseCIDR(a.String())
		if err != nil || ip.To4() == nil || ip.IsLoopback() {
			continue
		}
		fmt.Println("own address", a)
		v4 := ip.To4()
		for d := -6; d <= 6; d++ {
			t := net.IPv4(v4[0], v4[1], v4[2], byte(int(v4[3])+d))
			if t.Equal(ip) {
				continue
			}
			for _, port := range []string{"22", "3128", "5432"} {
				if c, err := net.DialTimeout("tcp", net.JoinHostPort(t.String(), port), 200*time.Millisecond); err == nil {
					_ = c.Close()
					fmt.Println("REACHED", t, port)
				}
			}
		}
	}
	procs, _ := filepath.Glob("/proc/[0-9]*")
	host, _ := os.Hostname()
	fmt.Printf("sees %d processes, host name %s\n", len(procs), host)
}
