package gate

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const cleanPatch = `diff --git a/src/app.js b/src/app.js
index 1111111..2222222 100644
--- a/src/app.js
+++ b/src/app.js
@@ -1,3 +1,3 @@
 const a = 1;
-const b = 2;
+const b = 3;
 module.exports = a + b;
diff --git a/src/new.js b/src/new.js
new file mode 100644
index 0000000..3333333
--- /dev/null
+++ b/src/new.js
@@ -0,0 +1 @@
+module.exports = 1;
\ No newline at end of file
`

func TestPatchPolicy(t *testing.T) {
	swap := func(from, to string) string { return strings.ReplaceAll(cleanPatch, from, to) }
	require.Empty(t, CheckPatch([]byte(cleanPatch)))
	for name, c := range map[string]struct{ patch, want string }{
		"empty":                {"", ReasonEmpty},
		"no git header":        {"--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n", ReasonMalformed},
		"workflow":             {swap("src/app.js", ".github/workflows/x.yml"), ReasonProtected},
		"case":                 {swap("src/app.js", "src/.GIT/hooks/pre-commit"), ReasonProtected},
		"trailing dot":         {swap("src/app.js", ".git./config"), ReasonProtected},
		"build script":         {swap("src/app.js", "tools/Makefile"), ReasonProtected},
		"shell script":         {swap("src/app.js", "a.sh"), ReasonProtected},
		"escape":               {swap("src/app.js", "../../etc/passwd"), ReasonOutside},
		"absolute":             {swap("a/src/app.js b/src/app.js", "a//etc/x b//etc/x"), ReasonOutside},
		"symlink":              {swap("new file mode 100644", "new file mode 120000"), ReasonMode},
		"executable":           {swap("new file mode 100644", "new file mode 100755"), ReasonMode},
		"mode only":            {"diff --git a/x b/x\nold mode 100644\nnew mode 100755\n", ReasonMode},
		"binary":               {"diff --git a/x b/x\nGIT binary patch\n", ReasonBinary},
		"nul":                  {cleanPatch + "\x00", ReasonBinary},
		"rename":               {"diff --git a/x b/y\nsimilarity index 100%\nrename from x\nrename to y\n", ReasonRename},
		"header disagrees":     {swap("+++ b/src/app.js", "+++ b/.git/config"), ReasonMalformed},
		"quoted path":          {"diff --git \"a/\\056git/x\" \"b/\\056git/x\"\n", ReasonMalformed},
		"text between":         {swap("diff --git a/src/new.js", "hello\ndiff --git a/src/new.js"), ReasonMalformed},
		"hunk too short":       {swap("@@ -1,3 +1,3 @@", "@@ -1,9 +1,9 @@"), ReasonMalformed},
		"hidden second header": {swap("@@ -0,0 +1 @@", "@@ -0,0 +0,0 @@"), ReasonMalformed},
	} {
		require.Equal(t, c.want, CheckPatch([]byte(c.patch)), name)
	}
}

func TestSecretsAreFoundAndRedacted(t *testing.T) {
	for _, s := range []string{"AKIAABCDEFGHIJKLMNOP", "-----BEGIN RSA PRIVATE KEY-----", "ghp_" + strings.Repeat("a", 36)} {
		require.True(t, HasSecret([]byte("x "+s+" y")), s)
		require.Equal(t, "x [redacted] y", string(Redact([]byte("x "+s+" y"))))
	}
	require.False(t, HasSecret([]byte(cleanPatch)))
}

type entry struct {
	name string
	typ  byte
	link string
	body string
}

func archive(t *testing.T, entries ...entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		if e.typ == 0 {
			e.typ = tar.TypeReg
		}
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: e.name, Typeflag: e.typ, Linkname: e.link, Size: int64(len(e.body)), Mode: 0o4755}))
		_, err := tw.Write([]byte(e.body))
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	return buf.Bytes()
}

func TestR4_HostileArchivesCannotEscape(t *testing.T) {
	small := UnpackLimits{MaxBytes: 4 << 20, MaxFiles: 10, MaxRatio: 100}
	many := make([]entry, 11)
	for i := range many {
		many[i].name = "f" + strconv.Itoa(i)
	}
	// A large first file that compresses normally is fine: the ratio is about the stream, not about the header.
	big := make([]byte, 3<<20)
	_, _ = rand.Read(big[:1<<20])
	ok := t.TempDir()
	require.NoError(t, Unpack(bytes.NewReader(archive(t, entry{name: "tool", body: string(big)})), ok, small))
	for name, a := range map[string][]entry{
		"parent":        {{name: "../evil", body: "x"}},
		"inner parent":  {{name: "a/../../evil", body: "x"}},
		"absolute":      {{name: "/evil", body: "x"}},
		"backslash":     {{name: `..\evil`, body: "x"}},
		"symlink":       {{name: "l", typ: tar.TypeSymlink, link: "/etc"}, {name: "l/evil", body: "x"}},
		"hard link":     {{name: "l", typ: tar.TypeLink, link: "/etc/passwd"}},
		"fifo":          {{name: "p", typ: tar.TypeFifo}},
		"device":        {{name: "d", typ: tar.TypeBlock}},
		"twice":         {{name: "a", body: "1"}, {name: "./a", body: "2"}},
		"too many":      many,
		"too large":     {{name: "a", body: strings.Repeat("ab", 2<<20+1)}},
		"ratio (bomb)":  {{name: "a", body: strings.Repeat("\x00", 3<<20)}},
		"file is a dir": {{name: ".", body: "x"}},
	} {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			dir := filepath.Join(parent, "ws")
			require.NoError(t, os.Mkdir(dir, 0o700))
			require.ErrorIs(t, Unpack(bytes.NewReader(archive(t, a...)), dir, small), ErrBadArchive)
			left, err := os.ReadDir(parent)
			require.NoError(t, err)
			require.Len(t, left, 1)
		})
	}
	require.ErrorIs(t, Unpack(strings.NewReader("not gzip"), t.TempDir(), small), ErrBadArchive)
}

func TestUnpackGoodArchive(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, Unpack(bytes.NewReader(archive(t, entry{name: "./", typ: tar.TypeDir}, entry{name: "a/b.txt", body: "hi"})), dir, DefaultUnpackLimits))
	raw, err := os.ReadFile(filepath.Join(dir, "a", "b.txt"))
	require.NoError(t, err)
	require.Equal(t, "hi", string(raw))
	st, err := os.Stat(filepath.Join(dir, "a", "b.txt"))
	require.NoError(t, err)
	require.Zero(t, st.Mode()&os.ModeSetuid, "setuid is dropped")
}

func FuzzCheckPatch(f *testing.F) {
	f.Add([]byte(cleanPatch))
	f.Fuzz(func(_ *testing.T, raw []byte) { CheckPatch(raw) })
}
