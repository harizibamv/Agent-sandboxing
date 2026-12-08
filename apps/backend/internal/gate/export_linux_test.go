package gate

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func workspace(t *testing.T) (string, *Workspace) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "ws")
	require.NoError(t, os.Mkdir(dir, 0o700))
	w, err := OpenWorkspace(dir)
	require.NoError(t, err)
	t.Cleanup(func() { _ = w.Close() })
	return dir, w
}

func reason(t *testing.T, err error) string {
	t.Helper()
	var r *RejectionError
	require.ErrorAs(t, err, &r)
	return r.Reason
}

func TestR4_LinksSpecialFilesAndEscapesAreRejected(t *testing.T) {
	dir, w := workspace(t)
	outside := filepath.Join(filepath.Dir(dir), "secret")
	require.NoError(t, os.WriteFile(outside, []byte("host secret"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "ok.txt"), []byte("fine"), 0o600))
	require.NoError(t, os.Symlink(outside, filepath.Join(dir, "abs")))
	require.NoError(t, os.Symlink("../secret", filepath.Join(dir, "rel")))
	require.NoError(t, os.Symlink("ok.txt", filepath.Join(dir, "inside")))
	require.NoError(t, os.Symlink("..", filepath.Join(dir, "up")))
	require.NoError(t, os.Symlink("/proc/self/root", filepath.Join(dir, "magic")))
	require.NoError(t, os.Link(filepath.Join(dir, "ok.txt"), filepath.Join(dir, "hard")))
	require.NoError(t, unix.Mkfifo(filepath.Join(dir, "fifo"), 0o600))
	require.NoError(t, os.Mkdir(filepath.Join(dir, "d"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "big"), make([]byte, MaxArtifact+1), 0o600))

	done := make(chan struct{})
	go func() {
		defer close(done)
		for name, want := range map[string]string{
			"abs": ReasonLink, "rel": ReasonLink, "inside": ReasonLink, "up/secret": ReasonLink, "magic/etc/passwd": ReasonLink, "hard": ReasonHardLink,
			"fifo": ReasonSpecial, "d": ReasonSpecial, "big": ReasonTooLarge, "../secret": ReasonOutsideRoot, "/etc/passwd": ReasonOutsideRoot, "none": ReasonNotFound,
		} {
			_, err := w.Read(name)
			var r *RejectionError
			if !errors.As(err, &r) || r.Reason != want {
				t.Errorf("%s: got %v, want %s", name, err, want)
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a special file blocked the export")
	}
}

// The guest is NOT frozen here. A file and its directory are swapped for links as fast as possible while exports run.
func TestR4_SwapDuringExportNeverLeaks(t *testing.T) {
	dir, w := workspace(t)
	const secret, good = "HOST-SECRET", "guest data"
	outDir := filepath.Join(filepath.Dir(dir), "out")
	require.NoError(t, os.Mkdir(outDir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(outDir, "f"), []byte(secret), 0o600))
	require.NoError(t, os.Mkdir(filepath.Join(dir, "d"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "d", "f"), []byte(good), 0o600))
	require.NoError(t, os.Symlink(outDir, filepath.Join(dir, "evil")))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "plain"), []byte(good), 0o600))
	require.NoError(t, os.Symlink(filepath.Join(outDir, "f"), filepath.Join(dir, "evilfile")))

	var stop atomic.Bool
	var swaps atomic.Int64
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		for !stop.Load() {
			for _, pair := range [][2]string{{"d", "evil"}, {"plain", "evilfile"}} {
				if unix.Renameat2(unix.AT_FDCWD, filepath.Join(dir, pair[0]), unix.AT_FDCWD, filepath.Join(dir, pair[1]), unix.RENAME_EXCHANGE) == nil {
					swaps.Add(1)
				}
			}
		}
	}()
	accepted, rejected := 0, 0
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end); {
		for _, name := range []string{"d/f", "plain"} {
			raw, err := w.Read(name)
			if err != nil {
				require.Contains(t, []string{ReasonLink, ReasonNotFound, ReasonUnreadable}, reason(t, err))
				rejected++
				continue
			}
			require.Equal(t, good, string(raw))
			accepted++
		}
	}
	stop.Store(true)
	<-finished
	t.Logf("accepted %d, rejected %d, swaps %d", accepted, rejected, swaps.Load())
	require.Positive(t, accepted, "the race must really be tried from both sides")
	require.Positive(t, rejected)
}

func TestExportRunsThePolicy(t *testing.T) {
	dir, w := workspace(t)
	write := func(name, s string) { require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(s), 0o600)) }
	write("a.diff", cleanPatch)
	write("b.diff", strings.ReplaceAll(cleanPatch, "src/app.js", ".github/workflows/ci.yml"))
	write("c.txt", "key AKIAABCDEFGHIJKLMNOP")
	_, err := w.Read("a.diff")
	require.NoError(t, err)
	_, err = w.Read("b.diff")
	require.Equal(t, ReasonProtected, reason(t, err))
	_, err = w.Read("c.txt")
	require.Equal(t, ReasonSecret, reason(t, err))
}
