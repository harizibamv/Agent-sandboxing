package sandbox

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	specs "github.com/opencontainers/runtime-spec/specs-go"
)

const (
	// firstGuestUID starts a range of user IDs that nothing else on the host uses.
	firstGuestUID = 100_000
	// GuestAgent is the agent's path in every root filesystem.
	GuestAgent = "/sbin/sandbox-guest"
	// WorkspaceDir is the only place that survives until export.
	WorkspaceDir = "/workspace"

	cpuPeriod = 100_000
	eperm     = 1
	enosys    = 38
)

// allowedSyscalls is what ordinary build tools need. Everything else fails with EPERM. It starts from
// Docker's default list and removes, among others: ptrace, process_vm_*, mount and its relatives, bpf, kexec,
// io_uring, keyctl, add_key, unshare, setns, chroot, name_to_handle_at, open_by_handle_at, perf_event_open,
// userfaultfd, mknod, module loading, clock setting and landlock.
const allowedSyscalls = `accept accept4 access alarm bind brk capget chdir chmod chown clock_getres clock_gettime clock_nanosleep
close close_range connect copy_file_range creat dup dup2 dup3 epoll_create epoll_create1 epoll_ctl epoll_ctl_old epoll_pwait epoll_pwait2
epoll_wait epoll_wait_old eventfd eventfd2 execve execveat exit exit_group faccessat faccessat2 fadvise64 fallocate fchdir fchmod fchmodat
fchmodat2 fchown fchownat fcntl fdatasync fgetxattr flistxattr flock fork fremovexattr fsetxattr fstat fstatfs fsync ftruncate futex
futex_waitv futimesat getcpu getcwd getdents getdents64 getegid geteuid getgid getgroups getitimer getpeername getpgid getpgrp getpid
getppid getpriority getrandom getresgid getresuid getrlimit get_robust_list getrusage getsid getsockname getsockopt get_thread_area gettid
gettimeofday getuid getxattr inotify_add_watch inotify_init inotify_init1 inotify_rm_watch ioctl io_cancel io_destroy io_getevents
io_setup io_submit kill lchown lgetxattr link linkat listen listxattr llistxattr lremovexattr lseek lsetxattr lstat madvise membarrier
memfd_create mincore mkdir mkdirat mlock mlock2 mlockall mmap mprotect mremap msync munlock munlockall munmap nanosleep newfstatat open
openat openat2 pause pidfd_open pidfd_send_signal pipe pipe2 poll ppoll prctl pread64 preadv preadv2 prlimit64 pselect6 pwrite64 pwritev
pwritev2 read readahead readlink readlinkat readv recvfrom recvmmsg recvmsg remap_file_pages removexattr rename renameat renameat2
restart_syscall rmdir rseq rt_sigaction rt_sigpending rt_sigprocmask rt_sigqueueinfo rt_sigreturn rt_sigsuspend rt_sigtimedwait
rt_tgsigqueueinfo sched_getaffinity sched_getattr sched_getparam sched_get_priority_max sched_get_priority_min sched_getscheduler
sched_rr_get_interval sched_setaffinity sched_setattr sched_setparam sched_setscheduler sched_yield select semctl semget semop semtimedop
sendfile sendmmsg sendmsg sendto setfsgid setfsuid setgid setgroups setitimer setpgid setpriority setregid setresgid setresuid setreuid
setrlimit set_robust_list setsid setsockopt set_thread_area set_tid_address setuid setxattr shmat shmctl shmdt shmget shutdown sigaltstack
signalfd signalfd4 socketpair splice stat statfs statx symlink symlinkat sync sync_file_range syncfs sysinfo tee tgkill time timer_create
timer_delete timerfd_create timerfd_gettime timerfd_settime timer_getoverrun timer_gettime timer_settime times tkill truncate umask uname
unlink unlinkat utime utimensat utimes vfork vmsplice wait4 waitid write writev arch_prctl`

const (
	afUnix  = 1
	afInet  = 2
	afInet6 = 10
	// cloneNamespaces is every CLONE_NEW* flag.
	cloneNamespaces = 0x7E020080
)

// GuestUID gives every sandbox its own user. The kernel counts processes per user, so with one shared user a fork
// bomb in one sandbox would use up the limit of all others under a shared-kernel driver.
func GuestUID(slot int) uint32 { return uint32(firstGuestUID + slot) } //nolint:gosec // slots are below 16384

func seccomp() *specs.LinuxSeccomp {
	deny, noSys := uint(eperm), uint(enosys)
	sockets := func(family uint64) specs.LinuxSyscall {
		return specs.LinuxSyscall{Names: []string{"socket"}, Action: specs.ActAllow, Args: []specs.LinuxSeccompArg{{Index: 0, Value: family, Op: specs.OpEqualTo}}}
	}
	return &specs.LinuxSeccomp{
		DefaultAction: specs.ActErrno, DefaultErrnoRet: &deny, Architectures: []specs.Arch{specs.ArchX86_64},
		Syscalls: []specs.LinuxSyscall{
			{Names: strings.Fields(allowedSyscalls), Action: specs.ActAllow},
			sockets(afUnix), sockets(afInet), sockets(afInet6), // no netlink, packet, vsock or alg sockets
			{Names: []string{"clone"}, Action: specs.ActAllow, Args: []specs.LinuxSeccompArg{{Index: 0, Value: cloneNamespaces, ValueTwo: 0, Op: specs.OpMaskedEqual}}},
			// The flags of clone3 are in memory and cannot be filtered. ENOSYS makes libc use clone.
			{Names: []string{"clone3"}, Action: specs.ActErrno, ErrnoRet: &noSys},
		},
	}
}

// OCISpec builds the runtime configuration. Both drivers use it, so hardening is written once.
func OCISpec(s Spec) *specs.Spec {
	mib := func(n int) int64 { return int64(n) << 20 }
	mem, swap, pids := mib(s.Limits.MemoryMiB), mib(s.Limits.MemoryMiB), int64(s.Limits.HostPids)
	quota, period := int64(s.Limits.VCPU)*cpuPeriod, uint64(cpuPeriod)
	oom := 500
	rlimit := func(kind string, n uint64) specs.POSIXRlimit { return specs.POSIXRlimit{Type: kind, Hard: n, Soft: n} }
	return &specs.Spec{
		Version:  "1.0.2",
		Hostname: "sandbox-" + s.ID.String()[24:],
		Root:     &specs.Root{Path: s.Rootfs, Readonly: true},
		Process: &specs.Process{
			Args: []string{GuestAgent}, Cwd: WorkspaceDir,
			User:         specs.User{UID: s.UID, GID: s.UID},
			Env:          []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=" + WorkspaceDir, "TMPDIR=/tmp"},
			Capabilities: &specs.LinuxCapabilities{},
			Rlimits: []specs.POSIXRlimit{
				rlimit("RLIMIT_NPROC", uint64(s.Limits.GuestProcs)), rlimit("RLIMIT_NOFILE", uint64(s.Limits.OpenFiles)), //nolint:gosec // small constants
				rlimit("RLIMIT_CORE", 0),
			},
			NoNewPrivileges: true, OOMScoreAdj: &oom,
		},
		Mounts: []specs.Mount{
			{Destination: "/proc", Type: "proc", Source: "proc", Options: []string{"nosuid", "noexec", "nodev"}},
			{Destination: "/dev", Type: "tmpfs", Source: "tmpfs", Options: []string{"nosuid", "strictatime", "mode=755", "size=64k"}},
			{Destination: "/dev/shm", Type: "tmpfs", Source: "shm", Options: []string{"nosuid", "noexec", "nodev", "mode=1777", "size=16m"}},
			{Destination: "/tmp", Type: "tmpfs", Source: "tmpfs", Options: []string{"nosuid", "noexec", "nodev", "mode=1777", fmt.Sprintf("size=%dm", s.Limits.TmpMiB)}},
			{Destination: WorkspaceDir, Type: "bind", Source: s.Workspace, Options: []string{"bind", "rw", "nosuid", "nodev"}},
			{Destination: "/etc/machine-id", Type: "bind", Source: s.MachineID, Options: []string{"bind", "ro", "nosuid", "nodev", "noexec"}},
		},
		Linux: &specs.Linux{
			CgroupsPath: s.CgroupPath,
			Resources: &specs.LinuxResources{
				Memory: &specs.LinuxMemory{Limit: &mem, Swap: &swap},
				CPU:    &specs.LinuxCPU{Quota: &quota, Period: &period},
				Pids:   &specs.LinuxPids{Limit: &pids},
			},
			Namespaces: []specs.LinuxNamespace{
				{Type: specs.PIDNamespace}, {Type: specs.IPCNamespace}, {Type: specs.UTSNamespace}, {Type: specs.MountNamespace},
				{Type: specs.CgroupNamespace}, {Type: specs.NetworkNamespace, Path: s.NetnsPath},
			},
			Seccomp: seccomp(),
			MaskedPaths: []string{"/proc/acpi", "/proc/asound", "/proc/kcore", "/proc/keys", "/proc/latency_stats", "/proc/timer_list",
				"/proc/timer_stats", "/proc/sched_debug", "/proc/scsi", "/sys/firmware", "/sys/devices/virtual/powercap"},
			ReadonlyPaths: []string{"/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys", "/proc/sysrq-trigger"},
		},
	}
}

// WriteBundle writes config.json into the bundle directory.
func WriteBundle(s Spec) error {
	raw, err := json.Marshal(OCISpec(s))
	if err != nil {
		return fmt.Errorf("encode bundle: %w", err)
	}
	if err := os.WriteFile(filepath.Join(s.BundleDir, "config.json"), raw, 0o600); err != nil {
		return fmt.Errorf("write bundle: %w", err)
	}
	return nil
}
