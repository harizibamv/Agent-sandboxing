// Package proxy is the only way out of a sandbox. It holds the real credentials.
package proxy

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
)

var errBlockedAddress = errors.New("name resolves to a blocked address")

func prefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(list))
	for i, s := range list {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

var (
	blockedV4 = prefixes("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
		"192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4")
	globalV6 = netip.MustParsePrefix("2000::/3")
	// Inside 2000::/3: Teredo and other special use, documentation, and 6to4, which wraps an IPv4 address.
	blockedV6 = prefixes("2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20")
)

// PublicAddress reports whether a is an ordinary public address. IPv6 is an allow-list: NAT64 (64:ff9b::/96),
// unique local, link-local, loopback and mapped forms are all outside 2000::/3.
func PublicAddress(a netip.Addr) bool {
	if a.Zone() != "" {
		return false
	}
	a = a.Unmap()
	blocked := blockedV4
	if !a.Is4() {
		if !globalV6.Contains(a) {
			return false
		}
		blocked = blockedV6
	}
	for _, p := range blocked {
		if p.Contains(a) {
			return false
		}
	}
	return a.IsValid()
}

// Resolver looks up a name. net.Resolver has this method.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// resolvePublic returns one address, or an error if any address in the answer is not public. Rejecting the
// whole answer stops an attacker from mixing a good and a bad address.
func resolvePublic(ctx context.Context, r Resolver, host string) (netip.Addr, error) {
	addrs, err := r.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("resolve: %w", err)
	}
	if len(addrs) == 0 {
		return netip.Addr{}, errors.New("resolve: no addresses")
	}
	pick := addrs[0].Unmap()
	for _, a := range addrs {
		if !PublicAddress(a) {
			return netip.Addr{}, errBlockedAddress
		}
		if a.Unmap().Is4() && !pick.Is4() {
			pick = a.Unmap()
		}
	}
	return pick, nil
}
