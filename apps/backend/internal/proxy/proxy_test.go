package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"agent-sandboxing/backend/internal/capability"
	"agent-sandboxing/backend/internal/lib/clock"
	"agent-sandboxing/backend/internal/lib/telemetry"
	"agent-sandboxing/backend/internal/model"
	"agent-sandboxing/backend/internal/policy"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

const secret = "real-credential-7f3a/+b"

var capKey = bytes.Repeat([]byte{9}, 32)

type fakeDNS struct {
	calls   atomic.Int32
	answers [][]string // one per lookup; the last repeats
}

func (f *fakeDNS) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	i := min(int(f.calls.Add(1))-1, len(f.answers)-1)
	out := make([]netip.Addr, 0, len(f.answers[i]))
	for _, s := range f.answers[i] {
		out = append(out, netip.MustParseAddr(s))
	}
	return out, nil
}

type rig struct {
	t    *testing.T
	p    *Proxy
	clk  *clock.Fake
	addr string
	dns  *fakeDNS
	seen atomic.Pointer[http.Request]
	seq  uint64
}

// newRig starts a TLS upstream named example.com (httptest's certificate) and one attachment.
func newRig(t *testing.T, upstream http.HandlerFunc) *rig {
	t.Helper()
	r := &rig{t: t, clk: clock.NewFake(time.Now()), dns: &fakeDNS{answers: [][]string{{"93.184.216.34"}}}}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.seen.Store(req.Clone(context.Background()))
		upstream(w, req)
	}))
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	port, err := strconv.Atoi(u.Port())
	require.NoError(t, err)
	rule := policy.Rule{Host: "example.com", Methods: []string{"GET", "POST"}, PathPrefixes: []string{"/pkg"}, Scheme: "https", Port: port,
		PinAddress: "127.0.0.1", // tests build the rule directly; the policy file refuses loopback
		Credential: &policy.Credential{Name: "tok", Header: "Authorization", Prefix: "Bearer "}}
	unpinned := rule
	unpinned.Host, unpinned.PinAddress = "rebind.example.com", ""
	log := zerolog.Nop()
	r.p = New(Options{
		Policies:    map[string]policy.Egress{"p": {Rules: []policy.Rule{rule, unpinned}}},
		Credentials: StaticCredentials{"tok": secret}, Resolver: r.dns, RootCAs: pool, Clock: r.clk, Log: &log, Metrics: telemetry.NewMetrics(),
		Listen: func(ctx context.Context, addr, _ string) (net.Listener, error) {
			ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
			if err == nil {
				r.addr = ln.Addr().String()
			}
			return ln, err
		},
	})
	require.NoError(t, r.p.Attach(context.Background(), Attach{SandboxID: "s1", Interface: "x", Address: "127.0.0.1:0", Key: capKey, Policy: "p", Deadline: r.clk.Now().Add(time.Hour)}))
	t.Cleanup(func() { r.p.Detach("s1") })
	return r
}

type reply struct {
	status int
	header http.Header
	body   string
	err    error
}

func (r *rig) raw(method, target, host string, seq uint64, sig string, extra ...string) reply {
	r.t.Helper()
	c, err := net.DialTimeout("tcp", r.addr, 2*time.Second)
	if err != nil {
		return reply{err: err}
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	msg := method + " " + target + " HTTP/1.1\r\nHost: " + host + "\r\n" + capability.HeaderSeq + ": " + strconv.FormatUint(seq, 10) + "\r\n" + capability.HeaderSignature + ": " + sig + "\r\nConnection: close\r\n"
	for _, h := range extra {
		msg += h + "\r\n"
	}
	if _, err := io.WriteString(c, msg+"\r\n"); err != nil {
		return reply{err: err}
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: method})
	if err != nil {
		return reply{err: err}
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return reply{resp.StatusCode, resp.Header, string(body), err}
}

func (r *rig) get(rawURL string, extra ...string) reply {
	r.t.Helper()
	r.seq++
	rest := strings.TrimPrefix(rawURL, "http://")
	host, uri := rest, "/"
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		host, uri = rest[:i], rest[i:]
	}
	return r.raw("GET", rawURL, host, r.seq, capability.Sign(capKey, "GET", host, uri, r.seq), extra...)
}

func (r *rig) lastEvent() model.SecurityEvent {
	r.t.Helper()
	ev, err := r.p.Renew("s1")
	require.NoError(r.t, err)
	require.NotEmpty(r.t, ev)
	return ev[len(ev)-1]
}

func ok(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "hello") }

func TestAllowedRequestGetsCredentialUpstreamOnly(t *testing.T) {
	r := newRig(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Set-Cookie", "a=b")
		_, _ = io.WriteString(w, "hello")
	})
	res := r.get("http://example.com/pkg/x?q=1", "Authorization: Bearer guest-made", "X-Forwarded-For: 1.2.3.4", "Cookie: c=d")
	require.NoError(t, res.err)
	require.Equal(t, 200, res.status)
	require.Equal(t, "hello", res.body)
	require.Empty(t, res.header.Get("Set-Cookie"))
	up := r.seen.Load()
	require.Equal(t, "Bearer "+secret, up.Header.Get("Authorization"), "the guest's value is replaced")
	require.Equal(t, "/pkg/x?q=1", up.RequestURI)
	for _, h := range []string{capability.HeaderSeq, capability.HeaderSignature, "X-Forwarded-For", "Cookie"} {
		require.Empty(t, up.Header.Get(h), h)
	}
}

func TestR1_CredentialNeverReachesTheGuest(t *testing.T) {
	pad := strings.Repeat("x", 32<<10-5) // puts the secret across the proxy's read buffer
	for name, fn := range map[string]http.HandlerFunc{
		"body":       func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, r.Header.Get("Authorization")) },
		"split body": func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, pad+secret+pad) },
		"flushed halves": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "a"+secret[:9])
			w.(http.Flusher).Flush()
			_, _ = io.WriteString(w, secret[9:])
		},
		"header": func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("X-Debug", secret) },
		"base64": func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(forms(secret)[1]) },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, fn)
			res := r.get("http://example.com/pkg/x")
			require.NotContains(t, res.body, secret)
			require.NotContains(t, res.body, secret[:9], "not even the start of it")
			for _, v := range res.header {
				require.NotContains(t, strings.Join(v, ""), secret)
			}
			require.Equal(t, "credential_in_reply", r.lastEvent().Type)
		})
	}
}

func TestR1_CompressedReplyIsRefused(t *testing.T) {
	r := newRig(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = io.WriteString(w, "zz")
	})
	require.Equal(t, 502, r.get("http://example.com/pkg/x").status)
	require.Equal(t, "identity", r.seen.Load().Header.Get("Accept-Encoding"))
}

func TestR2_OnlyListedDestinationsAreReachable(t *testing.T) {
	r := newRig(t, ok)
	for target, want := range map[string]string{
		"http://evil.example/pkg/x":                "not_allowed",
		"http://example.com/other":                 "not_allowed",
		"http://example.com:22/pkg/x":              "not_allowed",
		"http://169.254.169.254/latest/meta-data/": "blocked_address",
		"http://[::ffff:169.254.169.254]/latest":   "blocked_address",
		"http://10.0.0.1/pkg/x":                    "blocked_address",
		"http://93.184.216.34/pkg/x":               "address_literal",
		"http://example.com/pkg/../admin":          "ambiguous_path",
		"http://example.com/pkg/%2e%2e/admin":      "ambiguous_path",
		"http://example.com/pkg/..%2fadmin":        "ambiguous_path",
		"http://example.com/pkg//admin":            "ambiguous_path",
		"http://example.com/pkg/%252e%252e/admin":  "ambiguous_path",
		"http://example.com/pkg/x;/../../admin":    "ambiguous_path",
		"https://example.com/pkg/x":                "bad_request",
	} {
		r.seq++
		u, err := url.Parse(target)
		require.NoError(t, err)
		res := r.raw("GET", target, u.Host, r.seq, capability.Sign(capKey, "GET", u.Host, u.RequestURI(), r.seq))
		require.NoError(t, res.err, target)
		require.GreaterOrEqual(t, res.status, 400, target)
		require.Equal(t, want, r.lastEvent().Type, target)
	}
	require.Nil(t, r.seen.Load(), "nothing reached the upstream")
}

func TestR2_ConnectAndUpgradeAreRefused(t *testing.T) {
	r := newRig(t, ok)
	r.seq++
	res := r.raw("CONNECT", "example.com:443", "example.com:443", r.seq, capability.Sign(capKey, "CONNECT", "example.com:443", "example.com:443", r.seq))
	require.Equal(t, 405, res.status)
	require.Equal(t, "connect_refused", r.lastEvent().Type)
	require.Equal(t, 403, r.get("http://example.com/pkg/x", "Upgrade: websocket").status)
	require.Nil(t, r.seen.Load())
}

func TestR2_RedirectsAreCheckedAndNeverFollowed(t *testing.T) {
	var hits atomic.Int32
	var loc atomic.Value
	r := newRig(t, func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Location", loc.Load().(string))
		w.WriteHeader(302)
	})
	for _, bad := range []string{"http://169.254.169.254/latest", "https://evil.example/pkg/x", "/admin", "//evil.example/pkg", "https://example.com:8443/pkg/x", "file:///etc/passwd"} {
		loc.Store(bad)
		require.Equal(t, 403, r.get("http://example.com/pkg/x").status, bad)
		require.Equal(t, "redirect_blocked", r.lastEvent().Type, bad)
	}
	hits.Store(0)
	loc.Store("https://example.com/pkg/y")
	res := r.get("http://example.com/pkg/x")
	require.Equal(t, 302, res.status)
	require.Equal(t, "http://example.com/pkg/y", res.header.Get("Location"))
	require.EqualValues(t, 1, hits.Load(), "the guest must ask again")
}

func TestR2_DNSRebinding(t *testing.T) {
	r := newRig(t, ok)
	for _, answer := range [][]string{{"169.254.169.254"}, {"93.184.216.34", "10.0.0.1"}, {"::1"}, {"64:ff9b::a9fe:a9fe"}, {"::ffff:127.0.0.1"}, {"2002:7f00:1::"}, {"fd00:ec2::254"}} {
		r.dns.answers = [][]string{answer}
		require.Equal(t, 403, r.get("http://rebind.example.com/pkg/x").status, answer)
		require.Equal(t, "blocked_address", r.lastEvent().Type, answer)
	}
	// Good for the check, bad afterwards: there is no second lookup to win.
	dns := &fakeDNS{answers: [][]string{{"93.184.216.34"}, {"127.0.0.1"}}}
	a, err := resolvePublic(context.Background(), dns, "rebind.example.com")
	require.NoError(t, err)
	rule := &policy.Rule{Host: "rebind.example.com", Port: 443}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = r.p.transport(rule, a).DialContext(ctx, "tcp", "127.0.0.1:443")
	var op *net.OpError
	require.True(t, errors.As(err, &op))
	require.Equal(t, "93.184.216.34:443", op.Addr.String(), "the dialler ignores the name and uses the checked address")
	require.EqualValues(t, 1, dns.calls.Load())
}

func TestPublicAddress(t *testing.T) {
	for _, s := range strings.Fields("8.8.8.8 93.184.216.34 2606:4700::1111 ::ffff:8.8.8.8") {
		require.True(t, PublicAddress(netip.MustParseAddr(s)), s)
	}
	for _, s := range strings.Fields(`0.0.0.0 10.1.1.1 100.64.0.1 127.0.0.1 169.254.169.254 172.31.0.1 192.168.1.1 198.18.0.1 224.0.0.1 255.255.255.255
		::1 :: fe80::1 fc00::1 fd00:ec2::254 ff02::1 ::ffff:10.0.0.1 64:ff9b::7f00:1 2002:a00:1:: 2001::1 2001:db8::1 fe80::1%eth0 ::127.0.0.1`) {
		require.False(t, PublicAddress(netip.MustParseAddr(s)), s)
	}
}

func TestCapabilityChecks(t *testing.T) {
	r := newRig(t, ok)
	good := capability.Sign(capKey, "GET", "example.com", "/pkg/x", 5)
	send := func(target string, seq uint64, sig string) string {
		res := r.raw("GET", target, "example.com", seq, sig)
		require.NoError(t, res.err)
		return res.header.Get("X-Sandbox-Denied")
	}
	require.Equal(t, "signature_missing", send("http://example.com/pkg/x", 5, ""))
	require.Equal(t, "signature_invalid", send("http://example.com/pkg/y", 5, good))
	require.Equal(t, "signature_invalid", send("http://example.com/pkg/x", 6, good))
	require.Equal(t, "signature_invalid", send("http://example.com/pkg/x", 5, capability.Sign(bytes.Repeat([]byte{1}, 32), "GET", "example.com", "/pkg/x", 5)))
	require.Empty(t, send("http://example.com/pkg/x", 5, good))
	require.Equal(t, "replayed", send("http://example.com/pkg/x", 5, good))
	require.Equal(t, model.SourceCapability, r.lastEvent().Source)
}

func TestR6_DetachEndsAccessAtOnce(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	r := newRig(t, func(_ http.ResponseWriter, req *http.Request) {
		close(entered)
		select {
		case <-release:
		case <-req.Context().Done():
		}
	})
	done := make(chan reply, 1)
	go func() { done <- r.get("http://example.com/pkg/x") }()
	<-entered
	r.p.Detach("s1")
	select {
	case res := <-done:
		require.True(t, res.err != nil || res.status >= 500)
	case <-time.After(3 * time.Second):
		t.Fatal("a request in progress survived the detach")
	}
	require.Error(t, r.get("http://example.com/pkg/x").err, "the listener is closed")
	_, err := r.p.Renew("s1")
	require.ErrorIs(t, err, ErrNotAttached)
	require.Empty(t, r.p.Detach("s1"), "safe to repeat")
}

func TestR6_AccessExpiresWithoutRenewal(t *testing.T) {
	r := newRig(t, ok)
	r.clk.Advance(AttachmentTTL - time.Second)
	require.Equal(t, 200, r.get("http://example.com/pkg/x").status)
	_, err := r.p.Renew("s1")
	require.NoError(t, err)
	r.clk.Advance(AttachmentTTL + time.Second)
	require.Equal(t, "expired", r.get("http://example.com/pkg/x").header.Get("X-Sandbox-Denied"), "refused even before the scan")
	r.p.expire()
	require.Empty(t, r.p.Attached())
}

func TestControlSocketRoundTrip(t *testing.T) {
	r := newRig(t, ok)
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", t.TempDir()+"/c.sock")
	require.NoError(t, err)
	srv := &http.Server{Handler: r.p.ControlHandler(), ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()
	c := NewClient(ln.Addr().String())
	ctx := context.Background()
	r.get("http://evil.example/")
	ids, err := c.List(ctx)
	require.NoError(t, err)
	require.Equal(t, []string{"s1"}, ids)
	ev, err := c.Detach(ctx, "s1")
	require.NoError(t, err)
	require.Len(t, ev, 1)
	_, err = c.Renew(ctx, "s1")
	require.ErrorIs(t, err, ErrNotAttached)
	require.Error(t, c.Attach(ctx, Attach{SandboxID: "s2", Policy: "nope"}))
}
