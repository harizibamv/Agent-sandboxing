// Package gate checks every file that enters or leaves a sandbox.
package gate

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
	"unicode/utf8"
)

// UnpackLimits bound an input archive.
type UnpackLimits struct {
	MaxBytes int64
	MaxFiles int
	MaxRatio int64
}

// DefaultUnpackLimits fit inside the smallest workspace.
var DefaultUnpackLimits = UnpackLimits{MaxBytes: 256 << 20, MaxFiles: 8000, MaxRatio: 100}

const (
	ratioGrace   = 1 << 20 // small archives may compress well
	maxNameBytes = 512
	maxDepth     = 32
)

// ErrBadArchive is wrapped by every rejection caused by the archive itself.
var ErrBadArchive = errors.New("archive rejected")

func badArchive(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrBadArchive, fmt.Sprintf(format, a...))
}

type countReader struct {
	r io.Reader
	n int64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// Unpack extracts a .tar.gz into dir. It runs in an unprivileged helper inside the sandbox's cgroup and
// before any guest code. os.Root also confines every write, so a mistake in the name check is not enough
// to escape.
func Unpack(r io.Reader, dir string, lim UnpackLimits) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("open workspace: %w", err)
	}
	defer func() { _ = root.Close() }()
	in := &countReader{r: r}
	gz, err := gzip.NewReader(in)
	if err != nil {
		return badArchive("not a gzip file")
	}
	gz.Multistream(false)
	tr := tar.NewReader(gz)
	var total int64
	for files := 0; ; files++ {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return badArchive("damaged tar stream")
		}
		if h.Typeflag == tar.TypeXGlobalHeader { // written by `git archive`; it holds only a comment
			continue
		}
		if files >= lim.MaxFiles {
			return badArchive("more than %d entries", lim.MaxFiles)
		}
		name, err := entryName(h.Name)
		if err != nil {
			return err
		}
		if total += h.Size; h.Size < 0 || total > lim.MaxBytes {
			return badArchive("more than %d bytes", lim.MaxBytes)
		}
		if err := extract(root, tr, h, name, func() error {
			if done := total; done > ratioGrace && done/max(in.n, 1) > lim.MaxRatio {
				return badArchive("compression ratio is over %d", lim.MaxRatio)
			}
			return nil
		}); err != nil {
			return err
		}
	}
}

func entryName(raw string) (string, error) {
	if raw == "" || len(raw) > maxNameBytes || !utf8.ValidString(raw) || strings.ContainsAny(raw, "\\\x00") {
		return "", badArchive("invalid entry name")
	}
	if strings.HasPrefix(raw, "/") {
		return "", badArchive("absolute path")
	}
	for part := range strings.SplitSeq(raw, "/") {
		if part == ".." {
			return "", badArchive("path contains ..")
		}
	}
	name := path.Clean(raw)
	if strings.Count(name, "/") >= maxDepth {
		return "", badArchive("too many levels")
	}
	return name, nil
}

func extract(root *os.Root, tr io.Reader, h *tar.Header, name string, ratio func() error) error {
	switch h.Typeflag {
	case tar.TypeDir:
		if name == "." {
			return nil
		}
		return hostErr("create directory", root.MkdirAll(name, 0o755))
	case tar.TypeReg:
		if name == "." {
			return badArchive("invalid entry name")
		}
		if err := ratio(); err != nil {
			return err
		}
		if d := path.Dir(name); d != "." {
			if err := root.MkdirAll(d, 0o755); err != nil {
				return hostErr("create directory", err)
			}
		}
		mode := fs.FileMode(0o644)
		if h.Mode&0o111 != 0 {
			mode = 0o755
		}
		f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
		if errors.Is(err, fs.ErrExist) {
			return badArchive("the same path appears twice")
		}
		if err != nil {
			return hostErr("create file", err)
		}
		_, err = io.CopyN(f, tr, h.Size)
		return hostErr("write file", errors.Join(err, f.Close()))
	default:
		return badArchive("links and special files are not allowed")
	}
}

func hostErr(what string, err error) error {
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	return nil
}
