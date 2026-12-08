package hostops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/google/uuid"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

const (
	// ProxyPort is the only port a guest can reach.
	ProxyPort = 3128

	linkPrefix = "vh"
	maxSlots   = 1 << 14 // 10.200.0.0/16 in blocks of four
)

// firewall is the whole policy: a guest may open TCP to the proxy port on the address of its own link. All
// other packets from a guest are counted per link and dropped, and nothing is forwarded in either direction.
const firewall = `table inet sandbox {
	set drops {
		type ifname
		size 65536
		flags dynamic
		counter
	}
	chain input {
		type filter hook input priority -10; policy accept;
		iifname "vh*" jump guest
	}
	chain guest {
		meta nfproto ipv4 tcp dport 3128 fib daddr . iif type local accept
		update @drops { iifname } drop
		drop
	}
	chain forward {
		type filter hook forward priority -10; policy accept;
		iifname "vh*" update @drops { iifname } drop
		iifname "vh*" drop
		oifname "vh*" drop
	}
}
`

var firewallMust = []string{
	`iifname "vh*" jump guest`, "tcp dport 3128 fib daddr . iif type local accept", "\t\tdrop\n",
	`iifname "vh*" drop`, `oifname "vh*" drop`, "hook input", "hook forward",
}

func nft(ctx context.Context, stdin string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "nft", args...) //nolint:gosec // arguments are built here, never from guests
	cmd.Env = []string{"PATH=" + safePath}
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("nft %s: %w: %s", args[0], err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

// SetupNetwork installs the firewall and turns forwarding and IPv6 off.
func SetupNetwork(ctx context.Context) error {
	if _, err := nft(ctx, "table inet sandbox\ndelete table inet sandbox\n"+firewall, "-f", "-"); err != nil {
		return err
	}
	return setSysctls()
}

var sysctls = map[string]string{"net/ipv4/ip_forward": "0", "net/ipv6/conf/all/disable_ipv6": "1", "net/ipv6/conf/default/disable_ipv6": "1"}

func setSysctls() error {
	for k, v := range sysctls {
		p := filepath.Join("/proc/sys", k)
		if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) && strings.Contains(k, "ipv6") {
			continue // the kernel has no IPv6 at all
		}
		if err := os.WriteFile(p, []byte(v), 0o600); err != nil {
			return fmt.Errorf("set %s: %w", k, err)
		}
	}
	return nil
}

// VerifyNetwork reads the rules back from the kernel.
func VerifyNetwork(ctx context.Context) error {
	out, err := nft(ctx, "", "list", "table", "inet", "sandbox")
	if err != nil {
		return fmt.Errorf("%w: firewall: %w", ErrProtectionMissing, err)
	}
	for _, want := range firewallMust {
		if !strings.Contains(string(out), want) {
			return fmt.Errorf("%w: firewall rule %q", ErrProtectionMissing, strings.TrimSpace(want))
		}
	}
	for k, want := range sysctls {
		raw, err := os.ReadFile(filepath.Join("/proc/sys", k))
		if err == nil && strings.TrimSpace(string(raw)) != want {
			return fmt.Errorf("%w: %s is not %s", ErrProtectionMissing, k, want)
		}
	}
	return nil
}

func short(id uuid.UUID) string { return id.String()[24:] }

// LinkName is the host end of the sandbox's only link.
func LinkName(id uuid.UUID) string { return linkPrefix + short(id) }

func slotAddrs(slot int) (gateway, guest netip.Addr) {
	base := 10<<24 | 200<<16 | slot<<2
	at := func(n int) netip.Addr {
		v := base + n
		return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}) //nolint:gosec // bytes on purpose
	}
	return at(1), at(2)
}

// Gateway is the address of the sandbox's own proxy listener.
func Gateway(slot int) string {
	gw, _ := slotAddrs(slot)
	return netip.AddrPortFrom(gw, ProxyPort).String()
}

func ipNet(a netip.Addr) *netlink.Addr {
	return &netlink.Addr{IPNet: &net.IPNet{IP: a.AsSlice(), Mask: net.CIDRMask(30, 32)}}
}

// createNetns makes a namespace in a thread that is then thrown away.
func createNetns(path string) error {
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		return fmt.Errorf("create netns file: %w", err)
	}
	result := make(chan error, 1)
	go func() {
		runtime.LockOSThread() // never unlocked, so Go ends the thread with this goroutine
		result <- func() error {
			if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
				return fmt.Errorf("unshare: %w", err)
			}
			if err := setSysctls(); err != nil {
				return err
			}
			if err := unix.Mount("/proc/thread-self/ns/net", path, "", unix.MS_BIND, ""); err != nil {
				return fmt.Errorf("pin netns: %w", err)
			}
			return nil
		}()
	}()
	return <-result
}

// createLink gives the sandbox one veth pair, a /30 address, no default route and no DNS. The host end stays
// down until a run that needs the network is bound.
func createLink(id uuid.UUID, nsPath string, slot int) error {
	ns, err := netns.GetFromPath(nsPath)
	if err != nil {
		return fmt.Errorf("open netns: %w", err)
	}
	defer func() { _ = ns.Close() }()
	gw, guest := slotAddrs(slot)
	attrs := netlink.NewLinkAttrs()
	attrs.Name = LinkName(id)
	veth := &netlink.Veth{LinkAttrs: attrs, PeerName: "eth0", PeerNamespace: netlink.NsFd(int(ns))}
	if err := netlink.LinkAdd(veth); err != nil {
		return fmt.Errorf("create link: %w", err)
	}
	if err := netlink.AddrAdd(veth, ipNet(gw)); err != nil {
		return fmt.Errorf("set gateway address: %w", err)
	}
	inside, err := netlink.NewHandleAt(ns)
	if err != nil {
		return fmt.Errorf("enter netns: %w", err)
	}
	defer inside.Close()
	lo, err := inside.LinkByName("lo")
	if err != nil {
		return fmt.Errorf("find loopback: %w", err)
	}
	eth, err := inside.LinkByName("eth0")
	if err != nil {
		return fmt.Errorf("find guest link: %w", err)
	}
	if err := errors.Join(inside.LinkSetUp(lo), inside.AddrAdd(eth, ipNet(guest)), inside.LinkSetUp(eth)); err != nil {
		return fmt.Errorf("configure guest link: %w", err)
	}
	routes, err := inside.RouteList(nil, netlink.FAMILY_ALL)
	if err != nil {
		return fmt.Errorf("read guest routes: %w", err)
	}
	for _, r := range routes {
		if r.Gw != nil || r.Dst == nil || r.Dst.IP.IsUnspecified() {
			return fmt.Errorf("%w: the guest has a default route", ErrProtectionMissing)
		}
	}
	return nil
}

// SetLink turns the sandbox's only way out on or off, from the host side.
func SetLink(id uuid.UUID, up bool) error {
	link, err := netlink.LinkByName(LinkName(id))
	var missing netlink.LinkNotFoundError
	if errors.As(err, &missing) && !up {
		return nil
	}
	if err != nil {
		return fmt.Errorf("find link: %w", err)
	}
	if up {
		return netlink.LinkSetUp(link)
	}
	return netlink.LinkSetDown(link)
}

func linkState(id uuid.UUID) (exists, up bool, err error) {
	link, err := netlink.LinkByName(LinkName(id))
	var missing netlink.LinkNotFoundError
	if errors.As(err, &missing) {
		return false, false, nil
	}
	if err != nil {
		return false, false, fmt.Errorf("find link: %w", err)
	}
	return true, link.Attrs().Flags&net.FlagUp != 0, nil
}

func removeLink(id uuid.UUID) error {
	link, err := netlink.LinkByName(LinkName(id))
	var missing netlink.LinkNotFoundError
	if errors.As(err, &missing) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("find link: %w", err)
	}
	if err := netlink.LinkDel(link); err != nil && !errors.Is(err, unix.ENODEV) {
		return fmt.Errorf("remove link: %w", err)
	}
	return nil
}

// dropCount returns the packets from this sandbox that the firewall dropped.
func dropCount(ctx context.Context, id uuid.UUID) int64 {
	out, err := nft(ctx, "", "-j", "list", "set", "inet", "sandbox", "drops")
	if err != nil {
		return 0
	}
	var doc struct {
		Nftables []struct {
			Set *struct {
				Elem []struct {
					Elem struct {
						Val     string `json:"val"`
						Counter struct {
							Packets int64 `json:"packets"`
						} `json:"counter"`
					} `json:"elem"`
				} `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if json.Unmarshal(out, &doc) != nil {
		return 0
	}
	for _, item := range doc.Nftables {
		if item.Set == nil {
			continue
		}
		for _, e := range item.Set.Elem {
			if e.Elem.Val == LinkName(id) {
				return e.Elem.Counter.Packets
			}
		}
	}
	return 0
}

func forgetDrops(ctx context.Context, id uuid.UUID) {
	_, _ = nft(ctx, "", "delete", "element", "inet", "sandbox", "drops", "{", `"`+LinkName(id)+`"`, "}") //nolint:errcheck // absent if nothing was dropped
}
