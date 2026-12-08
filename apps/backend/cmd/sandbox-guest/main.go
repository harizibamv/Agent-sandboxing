//go:build linux

// Command sandbox-guest is the only program the host starts in a sandbox. It is static, has no network
// listener except a loopback forwarder, and holds nothing worth stealing.
package main

import (
	"fmt"
	"os"

	"agent-sandboxing/backend/internal/guest"
)

func main() {
	if len(os.Args) > 2 && os.Args[1] == guest.ExecArg {
		fmt.Fprintln(os.Stderr, "sandbox:", guest.Exec(os.Args[2:]))
		os.Exit(guest.ExitCannotRun)
	}
	// Run returns only when the host has closed the channel or something is broken.
	fmt.Fprintln(os.Stderr, "guest agent:", guest.Run(os.Stdin, os.Stdout))
	os.Exit(1)
}
