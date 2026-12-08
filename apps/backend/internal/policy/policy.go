// Package policy loads the operator's named profiles and egress policies.
//
// Callers of the API choose a name. They can never add a host, path or command, so a model that was
// tricked by hostile text cannot widen its own access.
package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
)

// File is the whole policy file.
type File struct {
	Profiles map[string]Profile `json:"profiles"`
	Policies map[string]Egress  `json:"policies"`
}

// Profile is a root filesystem plus the programs that may be started in it.
type Profile struct {
	Rootfs   string   `json:"rootfs"`
	Commands []string `json:"commands"`
	Env      []string `json:"env"`
}

// Egress is a named allow-list. No rules means no network at all.
type Egress struct {
	Rules []Rule `json:"rules"`
}

// Rule allows some methods and paths on one host.
type Rule struct {
	Host         string      `json:"host"`
	Methods      []string    `json:"methods"`
	PathPrefixes []string    `json:"path_prefixes"`
	Scheme       string      `json:"scheme"`
	Port         int         `json:"port"`
	PinAddress   string      `json:"pin_address,omitempty"`
	Credential   *Credential `json:"credential,omitempty"`
}

// Credential says which secret the proxy adds, and where. The secret itself is not in this file.
type Credential struct {
	Name   string `json:"name"`
	Header string `json:"header"`
	Prefix string `json:"prefix"`
}

var (
	nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	hostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
)

// Load reads and checks the policy file.
func Load(path string) (*File, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // operator-supplied path
	if err != nil {
		return nil, fmt.Errorf("read policy file: %w", err)
	}
	return Parse(raw)
}

// Parse rejects unknown fields, so a typing mistake cannot silently remove a restriction.
func Parse(raw []byte) (*File, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var f File
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("parse policy file: %w", err)
	}
	var errList []error
	for name, p := range f.Profiles {
		if !nameRe.MatchString(name) || !nameRe.MatchString(p.Rootfs) || len(p.Commands) == 0 {
			errList = append(errList, fmt.Errorf("profile %q is invalid", name))
		}
	}
	for name, e := range f.Policies {
		if !nameRe.MatchString(name) {
			errList = append(errList, fmt.Errorf("policy name %q is invalid", name))
		}
		for i := range e.Rules {
			if err := e.Rules[i].check(); err != nil {
				errList = append(errList, fmt.Errorf("policy %q rule %d: %w", name, i, err))
			}
		}
	}
	return &f, errors.Join(errList...)
}

func (r *Rule) check() error {
	if !hostRe.MatchString(r.Host) {
		return errors.New("host must be a lower-case name")
	}
	if _, err := netip.ParseAddr(r.Host); err == nil {
		return errors.New("host must be a name, not an address")
	}
	if len(r.Methods) == 0 || len(r.PathPrefixes) == 0 {
		return errors.New("methods and path_prefixes are required")
	}
	for _, m := range r.Methods {
		if !slices.Contains([]string{"GET", "HEAD", "POST"}, m) {
			return fmt.Errorf("method %q is not allowed", m)
		}
	}
	for _, p := range r.PathPrefixes {
		if !strings.HasPrefix(p, "/") {
			return errors.New("a path prefix must start with /")
		}
	}
	if r.Scheme != "https" {
		return errors.New("scheme must be https")
	}
	if r.Port < 1 || r.Port > 65535 {
		return errors.New("port is out of range")
	}
	if r.PinAddress != "" {
		a, err := netip.ParseAddr(r.PinAddress)
		if err != nil {
			return errors.New("pin_address is not an address")
		}
		if a = a.Unmap(); a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() {
			return errors.New("pin_address must not be loopback, link-local, multicast or unspecified")
		}
	}
	if c := r.Credential; c != nil && (c.Name == "" || c.Header == "") {
		return errors.New("credential needs a name and a header")
	}
	return nil
}

// AllowsCommand reports whether argv may be started under the profile.
func (p Profile) AllowsCommand(argv []string) bool {
	return len(argv) > 0 && (slices.Contains(p.Commands, argv[0]) || slices.Contains(p.Commands, "*"))
}

// Match returns the rule that allows the request, or nil. Default is deny.
// path must already be normalised.
func (e Egress) Match(host, method, path string) *Rule {
	for i := range e.Rules {
		r := &e.Rules[i]
		if r.Host != host || !slices.Contains(r.Methods, method) {
			continue
		}
		for _, prefix := range r.PathPrefixes {
			if path == prefix || strings.HasPrefix(path, strings.TrimSuffix(prefix, "/")+"/") {
				return r
			}
		}
	}
	return nil
}
