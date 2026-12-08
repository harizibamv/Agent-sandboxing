package gate

import (
	"bufio"
	"bytes"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Rejection reasons are stored and shown to users.
const (
	ReasonMalformed   = "malformed_patch"
	ReasonEmpty       = "empty_patch"
	ReasonProtected   = "protected_path"
	ReasonOutside     = "path_outside_repository"
	ReasonMode        = "mode_change_or_link"
	ReasonBinary      = "binary_content"
	ReasonRename      = "rename_not_supported"
	ReasonSecret      = "secret_pattern"
	ReasonNotFound    = "not_found"
	ReasonLink        = "link"
	ReasonSpecial     = "not_a_regular_file"
	ReasonHardLink    = "hard_link"
	ReasonTooLarge    = "too_large"
	ReasonOutsideRoot = "outside_workspace"
	ReasonUnreadable  = "unreadable"
)

// protectedDirs and protectedFiles can run code in CI, in Git or in a developer's build, so a patch that
// touches them needs a person, not this gate.
var (
	protectedDirs = map[string]bool{".git": true, ".github": true, ".gitlab": true, ".circleci": true, ".buildkite": true, ".githooks": true, ".husky": true,
		".vscode": true, ".idea": true, ".devcontainer": true, ".cargo": true}
	protectedFiles = map[string]bool{".gitlab-ci.yml": true, ".travis.yml": true, "jenkinsfile": true, "azure-pipelines.yml": true, "bitbucket-pipelines.yml": true,
		".gitmodules": true, ".gitattributes": true, ".gitconfig": true, ".npmrc": true, ".yarnrc": true, ".yarnrc.yml": true, "makefile": true, "gnumakefile": true,
		"taskfile.yml": true, "taskfile.yaml": true, "justfile": true, "dockerfile": true, "docker-compose.yml": true, "compose.yaml": true, "compose.yml": true,
		"package.json": true, "setup.py": true, "conftest.py": true, "build.rs": true, "build.gradle": true, "build.gradle.kts": true, "pom.xml": true, "cmakelists.txt": true,
		".pre-commit-config.yaml": true, ".envrc": true}
	protectedExt = map[string]bool{".sh": true, ".bash": true, ".ps1": true, ".bat": true, ".cmd": true, ".mk": true}

	hunkRe = regexp.MustCompile(`^@@ -(\d{1,9})(?:,(\d{1,9}))? \+(\d{1,9})(?:,(\d{1,9}))? @@`)
	fileRe = regexp.MustCompile(`^diff --git a/(\S+) b/(\S+)$`)
)

// CheckPatch parses a git-style unified diff strictly and returns "" or a rejection reason. A parser that
// skipped lines it did not understand could disagree with `git apply` about what the patch does.
func CheckPatch(raw []byte) string {
	if bytes.IndexByte(raw, 0) >= 0 || !utf8.Valid(raw) {
		return ReasonBinary
	}
	p := patchParser{}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		if reason := p.line(sc.Text()); reason != "" {
			return reason
		}
	}
	if sc.Err() != nil {
		return ReasonMalformed
	}
	return p.finish()
}

type patchParser struct {
	path             string
	files            int
	inHeader         bool
	sawOld, sawNew   bool
	oldNull, newNull bool
	added, deleted   bool
	oldLeft, newLeft int
	hunks            int
}

func (p *patchParser) line(s string) string {
	if p.oldLeft > 0 || p.newLeft > 0 {
		return p.hunkLine(s)
	}
	switch {
	case strings.HasPrefix(s, "diff --git "):
		return p.startFile(s)
	case p.files == 0:
		return ReasonMalformed
	case strings.HasPrefix(s, "@@ "):
		return p.startHunk(s)
	case s == `\ No newline at end of file` && p.hunks > 0:
		return ""
	case !p.inHeader:
		return ReasonMalformed
	}
	return p.header(s)
}

func (p *patchParser) startFile(s string) string {
	if reason := p.finishFile(); reason != "" {
		return reason
	}
	m := fileRe.FindStringSubmatch(s)
	if m == nil { // also quoted names, which hide unusual bytes
		return ReasonMalformed
	}
	if m[1] != m[2] {
		return ReasonRename
	}
	if reason := checkRepoPath(m[1]); reason != "" {
		return reason
	}
	*p = patchParser{path: m[1], files: p.files + 1, inHeader: true}
	return ""
}

func (p *patchParser) header(s string) string {
	switch {
	case strings.HasPrefix(s, "index "):
		if f := strings.Fields(s); len(f) == 3 && f[2] != "100644" && f[2] != "100755" {
			return ReasonMode
		}
	case s == "new file mode 100644":
		p.added = true
	case s == "deleted file mode 100644":
		p.deleted = true
	case strings.HasPrefix(s, "new file mode"), strings.HasPrefix(s, "deleted file mode"), strings.HasPrefix(s, "old mode"), strings.HasPrefix(s, "new mode"):
		return ReasonMode
	case strings.HasPrefix(s, "rename "), strings.HasPrefix(s, "copy "), strings.HasPrefix(s, "similarity "), strings.HasPrefix(s, "dissimilarity "):
		return ReasonRename
	case strings.HasPrefix(s, "GIT binary patch"), strings.HasPrefix(s, "Binary files "):
		return ReasonBinary
	case strings.HasPrefix(s, "--- ") && !p.sawOld:
		p.sawOld, p.oldNull = true, s == "--- /dev/null"
		if !p.oldNull && s != "--- a/"+p.path {
			return ReasonMalformed
		}
	case strings.HasPrefix(s, "+++ ") && p.sawOld && !p.sawNew:
		p.sawNew, p.newNull = true, s == "+++ /dev/null"
		if !p.newNull && s != "+++ b/"+p.path {
			return ReasonMalformed
		}
	default:
		return ReasonMalformed
	}
	return ""
}

func (p *patchParser) startHunk(s string) string {
	m := hunkRe.FindStringSubmatch(s)
	if m == nil || !p.sawNew || p.oldNull != p.added || p.newNull != p.deleted {
		return ReasonMalformed
	}
	count := func(v string) int {
		if v == "" {
			return 1
		}
		n, _ := strconv.Atoi(v) //nolint:errcheck // at most nine digits
		return n
	}
	p.oldLeft, p.newLeft = count(m[2]), count(m[4])
	if p.oldLeft+p.newLeft == 0 {
		return ReasonMalformed
	}
	p.inHeader = false
	p.hunks++
	return ""
}

func (p *patchParser) hunkLine(s string) string {
	if s == "" {
		s = " " // some tools strip the space of an empty context line
	}
	switch s[0] {
	case ' ':
		p.oldLeft--
		p.newLeft--
	case '-':
		p.oldLeft--
	case '+':
		p.newLeft--
	case '\\':
		return ""
	default:
		return ReasonMalformed
	}
	if p.oldLeft < 0 || p.newLeft < 0 {
		return ReasonMalformed
	}
	return ""
}

func (p *patchParser) finishFile() string {
	if p.files == 0 {
		return ""
	}
	if p.oldLeft > 0 || p.newLeft > 0 || (p.hunks == 0 && !p.added && !p.deleted) {
		return ReasonMalformed
	}
	return ""
}

func (p *patchParser) finish() string {
	if p.files == 0 {
		return ReasonEmpty
	}
	return p.finishFile()
}

func checkRepoPath(name string) string {
	if strings.HasPrefix(name, "/") || strings.ContainsAny(name, "\\\":") || path.Clean(name) != name || name == "." || name == ".." || strings.HasPrefix(name, "../") {
		return ReasonOutside
	}
	lower := strings.ToLower(name) // macOS and Windows ignore case
	parts := strings.Split(lower, "/")
	for _, d := range parts {
		// Windows ignores trailing dots and spaces, so ".git." is ".git" there.
		if protectedDirs[strings.TrimRight(d, ". ")] {
			return ReasonProtected
		}
	}
	base := strings.TrimRight(parts[len(parts)-1], ". ")
	if protectedFiles[base] || protectedExt[path.Ext(base)] || strings.HasPrefix(base, "dockerfile.") {
		return ReasonProtected
	}
	return ""
}

var secretRe = regexp.MustCompile(strings.Join([]string{
	`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`,
	`-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----`,
	`\bgh[pousr]_[A-Za-z0-9]{36,}\b`,
	`\bgithub_pat_[A-Za-z0-9_]{40,}\b`,
	`\bglpat-[A-Za-z0-9_-]{20,}\b`,
	`\bxox[abprs]-[A-Za-z0-9-]{10,}\b`,
	`\bnpm_[A-Za-z0-9]{36}\b`,
	`\bsk-[A-Za-z0-9_-]{32,}\b`,
	`\bAIza[0-9A-Za-z_-]{35}\b`,
	`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`,
}, "|"))

// HasSecret looks for well-known credential shapes. It is best effort, not proof of absence.
func HasSecret(raw []byte) bool { return secretRe.Match(raw) }

// Redact replaces well-known credential shapes in output. It is best effort.
func Redact(raw []byte) []byte { return secretRe.ReplaceAll(raw, []byte("[redacted]")) }
