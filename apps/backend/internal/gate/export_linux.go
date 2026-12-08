package gate

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"

	"golang.org/x/sys/unix"
)

// MaxArtifact is the largest exported file.
const MaxArtifact = 10 << 20

// RejectionError is a file that did not pass. It is a normal result, not a host failure.
type RejectionError struct{ Reason string }

func (r *RejectionError) Error() string { return "export rejected: " + r.Reason }

func reject(reason string) error { return &RejectionError{reason} }

// Workspace is an open handle on a sandbox's workspace. All paths are resolved from it by the kernel.
type Workspace struct{ fd int }

// OpenWorkspace opens the directory that hostd mounted.
func OpenWorkspace(dir string) (*Workspace, error) {
	fd, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open workspace: %w", err)
	}
	return &Workspace{fd: fd}, nil
}

func (w *Workspace) Close() error { return unix.Close(w.fd) }

// Read returns the checked content of one file.
//
// It stays safe even if the guest changes files at the same time (R4): the kernel refuses links while it
// resolves the path, every check is made on the open file and not on its name, and the bytes that are checked
// are the same bytes that are stored.
func (w *Workspace) Read(name string) ([]byte, error) {
	f, err := w.open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return nil, fmt.Errorf("stat export: %w", err)
	}
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFREG:
		return nil, reject(ReasonSpecial)
	case st.Nlink != 1:
		return nil, reject(ReasonHardLink)
	case st.Size > MaxArtifact:
		return nil, reject(ReasonTooLarge)
	}
	var buf bytes.Buffer
	n, err := io.Copy(&buf, io.LimitReader(f, MaxArtifact+1))
	if err != nil {
		return nil, fmt.Errorf("read export: %w", err)
	}
	if n > MaxArtifact { // it grew after the size check
		return nil, reject(ReasonTooLarge)
	}
	return buf.Bytes(), checkContent(name, buf.Bytes())
}

func (w *Workspace) open(name string) (*os.File, error) {
	if name == "" || strings.HasPrefix(name, "/") || strings.ContainsRune(name, 0) {
		return nil, reject(ReasonOutsideRoot)
	}
	fd, err := unix.Openat2(w.fd, name, &unix.OpenHow{
		// O_NONBLOCK: opening a FIFO must not hang the host.
		Flags:   unix.O_RDONLY | unix.O_NONBLOCK | unix.O_NOCTTY | unix.O_CLOEXEC | unix.O_NOFOLLOW,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV,
	})
	switch {
	case err == nil:
		return os.NewFile(uintptr(fd), "export"), nil
	case errors.Is(err, unix.ELOOP):
		return nil, reject(ReasonLink)
	case errors.Is(err, unix.EXDEV):
		return nil, reject(ReasonOutsideRoot)
	case errors.Is(err, unix.ENOENT), errors.Is(err, unix.ENOTDIR):
		return nil, reject(ReasonNotFound)
	case errors.Is(err, unix.ENXIO), errors.Is(err, unix.ENODEV):
		return nil, reject(ReasonSpecial)
	case errors.Is(err, unix.EACCES), errors.Is(err, unix.EPERM), errors.Is(err, unix.EAGAIN), errors.Is(err, unix.ENAMETOOLONG):
		return nil, reject(ReasonUnreadable)
	default:
		return nil, fmt.Errorf("open export: %w", err)
	}
}

func checkContent(name string, raw []byte) error {
	if ext := strings.ToLower(path.Ext(name)); ext == ".diff" || ext == ".patch" {
		if reason := CheckPatch(raw); reason != "" {
			return reject(reason)
		}
	}
	if HasSecret(raw) {
		return reject(ReasonSecret)
	}
	return nil
}
