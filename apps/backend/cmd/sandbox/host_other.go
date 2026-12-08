//go:build !linux

package main

import (
	"context"
	"errors"
)

func init() {
	for _, n := range []string{"host", "hostd", "proxy", "reaper", "check", "unpack"} {
		commands[n] = func(context.Context, []string) error { return errors.New("this role needs Linux; use docker compose") }
	}
}
