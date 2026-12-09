package hostops

import (
	"errors"
	"fmt"
	"io"
	"os"

	"agent-sandboxing/backend/internal/gate"

	"golang.org/x/sys/unix"
)

const exitNoSpace = 66

// UnpackMain is the body of the unprivileged `unpack` helper. It returns the exit code.
func UnpackMain(dir string) int {
	err := gate.Unpack(os.Stdin, dir, gate.DefaultUnpackLimits)
	// Read the rest so that the parent never blocks on a full pipe.
	_, _ = io.Copy(io.Discard, os.Stdin)
	if err == nil {
		return 0
	}
	fmt.Fprintln(os.Stderr, err)
	if errors.Is(err, gate.ErrBadArchive) {
		return ExitBadArchive
	}
	if errors.Is(err, unix.ENOSPC) {
		return exitNoSpace
	}
	return 1
}
