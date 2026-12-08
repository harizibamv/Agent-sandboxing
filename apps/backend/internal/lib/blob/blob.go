// Package blob stores inputs, logs and artifacts outside PostgreSQL.
package blob

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

var (
	// ErrTooLarge reports content over the caller's limit.
	ErrTooLarge = errors.New("content is too large")
	// ErrNotFound reports a missing key.
	ErrNotFound = errors.New("blob not found")

	keyRe = regexp.MustCompile(`^[a-z]+/[0-9a-f-]{1,80}$`)
)

// Store is the interface production would implement with S3.
type Store interface {
	// Put stores at most limit bytes and returns the SHA-256 and size.
	Put(ctx context.Context, key string, r io.Reader, limit int64) (sum string, size int64, err error)
	Open(ctx context.Context, key string) (io.ReadCloser, int64, error)
	Delete(ctx context.Context, key string) error
	// DeleteOlderThan removes blobs of one kind by age.
	DeleteOlderThan(ctx context.Context, kind string, cutoff time.Time) (int, error)
}

// Disk keeps blobs in a directory.
type Disk struct{ dir string }

// NewDisk creates the directory if needed.
func NewDisk(dir string) (*Disk, error) {
	if err := os.MkdirAll(dir, 0o770); err != nil { //nolint:gosec // shared by group between API and host
		return nil, fmt.Errorf("create blob directory: %w", err)
	}
	return &Disk{dir: dir}, nil
}

// path accepts only generated keys such as "input/0193-...", so it cannot leave the directory.
func (d *Disk) path(key string) (string, error) {
	if !keyRe.MatchString(key) {
		return "", fmt.Errorf("invalid blob key %q", key)
	}
	return filepath.Join(d.dir, filepath.FromSlash(key)), nil
}

func (d *Disk) Put(ctx context.Context, key string, r io.Reader, limit int64) (string, int64, error) {
	p, err := d.path(key)
	if err != nil {
		return "", 0, err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o770); err != nil { //nolint:gosec // see NewDisk
		return "", 0, fmt.Errorf("create blob directory: %w", err)
	}
	f, err := os.CreateTemp(filepath.Dir(p), ".tmp-*")
	if err != nil {
		return "", 0, fmt.Errorf("create blob: %w", err)
	}
	defer func() { _ = f.Close(); _ = os.Remove(f.Name()) }()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(ctxReader{ctx, r}, limit+1))
	if err != nil {
		return "", 0, fmt.Errorf("write blob: %w", err)
	}
	if n > limit {
		return "", 0, ErrTooLarge
	}
	if err := errors.Join(f.Chmod(0o660), f.Sync(), f.Close()); err != nil {
		return "", 0, fmt.Errorf("close blob: %w", err)
	}
	if err := os.Rename(f.Name(), p); err != nil {
		return "", 0, fmt.Errorf("publish blob: %w", err)
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func (d *Disk) Open(_ context.Context, key string) (io.ReadCloser, int64, error) {
	p, err := d.path(key)
	if err != nil {
		return nil, 0, err
	}
	f, err := os.Open(p) //nolint:gosec // key is checked
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, ErrNotFound
	}
	if err != nil {
		return nil, 0, fmt.Errorf("open blob: %w", err)
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, fmt.Errorf("stat blob: %w", err)
	}
	return f, st.Size(), nil
}

func (d *Disk) Delete(_ context.Context, key string) error {
	p, err := d.path(key)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("delete blob: %w", err)
	}
	return nil
}

func (d *Disk) DeleteOlderThan(ctx context.Context, kind string, cutoff time.Time) (int, error) {
	entries, err := os.ReadDir(filepath.Join(d.dir, filepath.Base(kind)))
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("list blobs: %w", err)
	}
	n := 0
	for _, e := range entries {
		if ctx.Err() != nil {
			return n, ctx.Err()
		}
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() || !info.ModTime().Before(cutoff) {
			continue
		}
		if os.Remove(filepath.Join(d.dir, filepath.Base(kind), e.Name())) == nil {
			n++
		}
	}
	return n, nil
}

type ctxReader struct {
	ctx context.Context //nolint:containedctx // lives for one copy
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}
