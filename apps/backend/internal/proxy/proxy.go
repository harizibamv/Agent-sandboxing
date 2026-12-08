package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"agent-sandboxing/backend/internal/capability"
	"agent-sandboxing/backend/internal/lib/clock"
	"agent-sandboxing/backend/internal/lib/telemetry"
	"agent-sandboxing/backend/internal/model"
	"agent-sandboxing/backend/internal/policy"

	"github.com/rs/zerolog"
)

const (
	// AttachmentTTL is how long access lasts without a renewal from hostd.
	AttachmentTTL = 15 * time.Second

	maxRequestBody  = 1 << 20
	maxReplyBody    = 64 << 20
	maxTotalReply   = 512 << 20
	maxConcurrent   = 32
	maxEvents       = 200
	maxURL          = 4096
	maxTransports   = 256
	upstreamTimeout = 60 * time.Second
	dialTimeout     = 5 * time.Second
	expiryScan      = time.Second
)

var (
	// ErrUnknownPolicy reports a policy name that the operator did not define.
	ErrUnknownPolicy = errors.New("unknown policy")
	// ErrNotAttached means the attachment expired, was detached, or the proxy restarted.
	ErrNotAttached = errors.New("not attached")
)

// CredentialStore returns a secret by name. A vault client would implement it in production.
type CredentialStore interface {
	Credential(ctx context.Context, name string) (string, error)
}

// StaticCredentials is the local fake.
type StaticCredentials map[string]string

func (s StaticCredentials) Credential(_ context.Context, name string) (string, error) {
	if v := s[name]; v != "" {
		return v, nil
	}
	return "", fmt.Errorf("credential %q is not configured", name)
}

// ListenFunc opens a listener that accepts only connections from one interface.
type ListenFunc func(ctx context.Context, addr, iface string) (net.Listener, error)

// Options configures the proxy.
type Options struct {
	Policies    map[string]policy.Egress
	Credentials CredentialStore
	Resolver    Resolver
	RootCAs     *x509.CertPool
	Listen      ListenFunc
	Clock       clock.Clock
	Log         *zerolog.Logger
	Metrics     *telemetry.Metrics
}

// Proxy serves one listener per attached sandbox.
type Proxy struct {
	Options

	mu          sync.Mutex
	attachments map[string]*attachment

	tmu        sync.Mutex
	transports map[string]*http.Transport
}

// New returns a proxy with no attachments, so a restart always starts closed.
func New(o Options) *Proxy {
	return &Proxy{Options: o, attachments: map[string]*attachment{}, transports: map[string]*http.Transport{}}
}

// Attach is what hostd sends when a run may use the network.
type Attach struct {
	SandboxID string    `json:"sandbox_id"`
	Interface string    `json:"interface"`
	Address   string    `json:"address"`
	Key       []byte    `json:"key"`
	Policy    string    `json:"policy"`
	Deadline  time.Time `json:"deadline"`
}

type attachment struct {
	p        *Proxy
	id       string
	key      []byte
	egress   policy.Egress
	deadline time.Time
	replay   replayGuard
	srv      *http.Server
	ctx      context.Context //nolint:containedctx // cancelled on detach to end requests in progress
	cancel   context.CancelFunc
	slots    chan struct{}

	mu      sync.Mutex
	expires time.Time
	events  []model.SecurityEvent
	replies int64
}

// Attach opens the listener. The listener is the identity: a header can never change it.
func (p *Proxy) Attach(ctx context.Context, a Attach) error {
	egress, ok := p.Policies[a.Policy]
	if !ok {
		return ErrUnknownPolicy
	}
	if a.SandboxID == "" || len(a.Key) < 32 || a.Interface == "" {
		return errors.New("incomplete attachment")
	}
	now := p.Clock.Now()
	if !a.Deadline.After(now) {
		return errors.New("attachment deadline has passed")
	}
	ln, err := p.Listen(ctx, a.Address, a.Interface)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	at := &attachment{p: p, id: a.SandboxID, key: a.Key, egress: egress, deadline: a.Deadline, expires: now.Add(AttachmentTTL), slots: make(chan struct{}, maxConcurrent)}
	at.ctx, at.cancel = context.WithCancel(context.WithoutCancel(ctx))
	at.srv = &http.Server{Handler: at, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: upstreamTimeout + 10*time.Second,
		IdleTimeout: 30 * time.Second, MaxHeaderBytes: 32 << 10, ErrorLog: nil}
	p.mu.Lock()
	if _, dup := p.attachments[a.SandboxID]; dup {
		p.mu.Unlock()
		at.cancel()
		_ = ln.Close()
		return errors.New("sandbox is already attached")
	}
	p.attachments[a.SandboxID] = at
	p.mu.Unlock()
	go func() { _ = at.srv.Serve(ln) }()
	return nil
}

// Renew extends access and returns the events seen since the last call.
func (p *Proxy) Renew(id string) ([]model.SecurityEvent, error) {
	p.mu.Lock()
	at := p.attachments[id]
	p.mu.Unlock()
	if at == nil {
		return nil, ErrNotAttached
	}
	at.mu.Lock()
	defer at.mu.Unlock()
	at.expires = p.Clock.Now().Add(AttachmentTTL)
	return at.drain(), nil
}

// Detach revokes access. When it returns, the listener and every open connection are closed. It is safe to repeat.
func (p *Proxy) Detach(id string) []model.SecurityEvent {
	p.mu.Lock()
	at := p.attachments[id]
	delete(p.attachments, id)
	p.mu.Unlock()
	if at == nil {
		return nil
	}
	at.cancel()
	_ = at.srv.Close()
	at.mu.Lock()
	defer at.mu.Unlock()
	at.expires = time.Time{}
	return at.drain()
}

// Attached lists the current sandbox IDs.
func (p *Proxy) Attached() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]string, 0, len(p.attachments))
	for id := range maps.Keys(p.attachments) {
		out = append(out, id)
	}
	return out
}

// RunExpiry closes attachments that hostd stopped renewing, until ctx ends.
func (p *Proxy) RunExpiry(ctx context.Context) {
	t := time.NewTicker(expiryScan)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			for _, id := range p.Attached() {
				p.Detach(id)
			}
			return
		case <-t.C:
			p.expire()
		}
	}
}

func (p *Proxy) expire() {
	for _, id := range p.Attached() {
		p.mu.Lock()
		at := p.attachments[id]
		p.mu.Unlock()
		if at != nil && !at.active() {
			p.Detach(id)
			p.Log.Warn().Str("sandbox_id", id).Msg("attachment expired")
		}
	}
}

// drain must be called with at.mu held.
func (at *attachment) drain() []model.SecurityEvent {
	ev := at.events
	at.events = nil
	return ev
}

func (at *attachment) active() bool {
	at.mu.Lock()
	defer at.mu.Unlock()
	now := at.p.Clock.Now()
	return now.Before(at.expires) && now.Before(at.deadline)
}

func (at *attachment) event(source model.SecuritySource, typ string, detail map[string]any) {
	at.p.Metrics.Denials.WithLabelValues(string(source), typ).Inc()
	at.p.Log.Info().Str("sandbox_id", at.id).Str("source", string(source)).Str("type", typ).Msg("denied")
	at.mu.Lock()
	defer at.mu.Unlock()
	if len(at.events) < maxEvents {
		at.events = append(at.events, model.SecurityEvent{Source: source, Type: typ, Detail: detail, At: at.p.Clock.Now()})
	}
}

// denial is a refused request.
type denial struct {
	source model.SecuritySource
	typ    string
	status int
}

func deny(typ string, status int) *denial { return &denial{model.SourceProxy, typ, status} }

func (at *attachment) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	select {
	case at.slots <- struct{}{}:
		defer func() { <-at.slots }()
	default:
		http.Error(w, "too many requests at once", http.StatusTooManyRequests)
		return
	}
	target, d := at.check(r)
	if d == nil {
		d = at.forward(w, r, target)
	}
	if d == nil {
		return
	}
	at.event(d.source, d.typ, map[string]any{"method": clip(r.Method, 16), "host": clip(r.Host, 255), "path": clip(r.URL.Path, 200)})
	w.Header().Set("Connection", "close")
	w.Header().Set("X-Sandbox-Denied", d.typ)
	http.Error(w, "denied by sandbox policy: "+d.typ, d.status)
}

func clip(s string, n int) string {
	if len(s) > n {
		s = s[:n]
	}
	return strings.ToValidUTF8(s, "?")
}

type target struct {
	rule *policy.Rule
	uri  string
}

func (at *attachment) check(r *http.Request) (target, *denial) {
	if !at.active() {
		return target{}, &denial{model.SourceCapability, "expired", http.StatusForbidden}
	}
	uri := r.URL.RequestURI()
	if r.Method == http.MethodConnect {
		uri = r.Host
	}
	if reason := verify(at.key, &at.replay, r, uri); reason != "" {
		return target{}, &denial{model.SourceCapability, reason, http.StatusForbidden}
	}
	switch {
	case r.Method == http.MethodConnect:
		return target{}, deny("connect_refused", http.StatusMethodNotAllowed)
	case r.Header.Get("Upgrade") != "":
		return target{}, deny("upgrade_refused", http.StatusForbidden)
	case r.URL.Scheme != "http" || r.URL.User != nil || len(uri) > maxURL:
		return target{}, deny("bad_request", http.StatusBadRequest)
	case r.ContentLength > maxRequestBody:
		return target{}, deny("request_too_large", http.StatusRequestEntityTooLarge)
	}
	host, port := r.Host, ""
	if h, p, err := net.SplitHostPort(r.Host); err == nil {
		host, port = h, p
	}
	host = strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if a, err := netip.ParseAddr(host); err == nil {
		if PublicAddress(a) {
			return target{}, deny("address_literal", http.StatusForbidden)
		}
		return target{}, deny("blocked_address", http.StatusForbidden)
	}
	clean, ok := normalisePath(r.URL)
	if !ok {
		return target{}, deny("ambiguous_path", http.StatusBadRequest)
	}
	rule := at.egress.Match(host, r.Method, clean)
	if rule == nil || (port != "" && port != "80") {
		return target{}, deny("not_allowed", http.StatusForbidden)
	}
	return target{rule: rule, uri: uri}, nil
}

// normalisePath refuses any path that two servers could read differently.
func normalisePath(u *url.URL) (string, bool) {
	esc := strings.ToLower(u.EscapedPath())
	if strings.Contains(esc, "%2f") || strings.Contains(esc, "%5c") || strings.Contains(esc, "%25") || strings.ContainsAny(u.Path, "\\;") {
		return "", false
	}
	if strings.ContainsFunc(u.Path, func(r rune) bool { return r < 0x20 || r == 0x7f }) || !strings.HasPrefix(u.Path, "/") {
		return "", false
	}
	want := path.Clean(u.Path)
	if want != u.Path && want+"/" != u.Path {
		return "", false
	}
	return u.Path, true
}

// dropRequest are headers the guest may not send on. Everything that looks like identity or a credential goes.
var dropRequest = []string{capability.HeaderSeq, capability.HeaderSignature, "Authorization", "Proxy-Authorization", "Proxy-Connection", "Cookie", "Forwarded", "X-Forwarded-For",
	"X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-Ip", "X-Api-Key", "X-Auth-Token", "Npm-Otp", "Connection", "Keep-Alive", "Te", "Trailer", "Upgrade", "Transfer-Encoding", "Expect"}

var dropReply = []string{"Set-Cookie", "Authorization", "Www-Authenticate", "Proxy-Authenticate", "Proxy-Authorization", "Alt-Svc", "Connection", "Keep-Alive", "Trailer",
	"Transfer-Encoding", "Upgrade", "Strict-Transport-Security", "Content-Length"}

func (at *attachment) forward(w http.ResponseWriter, r *http.Request, t target) *denial {
	ctx, cancel := context.WithTimeout(r.Context(), upstreamTimeout)
	defer cancel()
	stop := context.AfterFunc(at.ctx, cancel)
	defer stop()

	addr, d := at.p.address(ctx, t.rule)
	if d != nil {
		return d
	}
	out, err := http.NewRequestWithContext(ctx, r.Method, "https://"+net.JoinHostPort(t.rule.Host, strconv.Itoa(t.rule.Port))+t.uri, http.MaxBytesReader(w, r.Body, maxRequestBody))
	if err != nil {
		return deny("bad_request", http.StatusBadRequest)
	}
	out.ContentLength = r.ContentLength
	if r.ContentLength == 0 {
		out.Body = http.NoBody
	}
	out.Host = t.rule.Host
	out.Header = r.Header.Clone()
	for _, h := range dropRequest {
		out.Header.Del(h)
	}
	for _, h := range strings.Split(r.Header.Get("Connection"), ",") {
		out.Header.Del(strings.TrimSpace(h))
	}
	out.Header.Set("Accept-Encoding", "identity") // a compressed reply could hide the credential
	var secrets [][]byte
	if c := t.rule.Credential; c != nil {
		secret, err := at.p.Credentials.Credential(ctx, c.Name)
		if err != nil {
			at.p.Log.Error().Str("credential", c.Name).Msg("credential is not available")
			http.Error(w, "upstream is not available", http.StatusBadGateway)
			return nil
		}
		out.Header.Set(c.Header, c.Prefix+secret)
		secrets = forms(secret)
	}

	resp, err := at.p.transport(t.rule, addr).RoundTrip(out) // RoundTrip never follows redirects
	if err != nil {
		// The error text stays on the host: it can contain addresses.
		at.p.Log.Warn().Err(err).Str("sandbox_id", at.id).Str("host", t.rule.Host).Msg("upstream failed")
		http.Error(w, "upstream is not available", http.StatusBadGateway)
		return nil
	}
	defer func() { _ = resp.Body.Close() }()
	return at.reply(w, r, resp, secrets)
}

// address returns the operator's pin, or resolves the name here. The guest has no part in DNS.
func (p *Proxy) address(ctx context.Context, rule *policy.Rule) (netip.Addr, *denial) {
	if rule.PinAddress != "" {
		return netip.MustParseAddr(rule.PinAddress), nil
	}
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	a, err := resolvePublic(ctx, p.Resolver, rule.Host)
	if errors.Is(err, errBlockedAddress) {
		return a, deny("blocked_address", http.StatusForbidden)
	}
	if err != nil {
		return a, deny("resolve_failed", http.StatusBadGateway)
	}
	return a, nil
}

// transport connects only to the address that was checked, whatever DNS says later.
func (p *Proxy) transport(rule *policy.Rule, addr netip.Addr) *http.Transport {
	to := netip.AddrPortFrom(addr, uint16(rule.Port)).String() //nolint:gosec // range is checked by policy
	key := rule.Host + "|" + to
	p.tmu.Lock()
	defer p.tmu.Unlock()
	if t := p.transports[key]; t != nil {
		return t
	}
	if len(p.transports) >= maxTransports {
		for k, t := range p.transports {
			t.CloseIdleConnections()
			delete(p.transports, k)
		}
	}
	d := &net.Dialer{Timeout: dialTimeout}
	t := &http.Transport{
		Proxy:               nil,
		DialContext:         func(ctx context.Context, _, _ string) (net.Conn, error) { return d.DialContext(ctx, "tcp", to) },
		TLSClientConfig:     &tls.Config{ServerName: rule.Host, RootCAs: p.RootCAs, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: dialTimeout, ResponseHeaderTimeout: 30 * time.Second, MaxResponseHeaderBytes: 64 << 10,
		MaxIdleConnsPerHost: 16, MaxConnsPerHost: 128, IdleConnTimeout: 30 * time.Second, DisableCompression: true,
	}
	p.transports[key] = t
	return t
}

func (at *attachment) reply(w http.ResponseWriter, r *http.Request, resp *http.Response, secrets [][]byte) *denial {
	if resp.StatusCode == http.StatusSwitchingProtocols {
		return deny("upgrade_refused", http.StatusBadGateway)
	}
	if e := resp.Header.Get("Content-Encoding"); e != "" && e != "identity" {
		return deny("encoded_reply", http.StatusBadGateway)
	}
	if resp.ContentLength > maxReplyBody {
		return deny("reply_too_large", http.StatusBadGateway)
	}
	if loc := resp.Header.Get("Location"); loc != "" {
		next, ok := at.redirect(r, loc)
		if !ok {
			return deny("redirect_blocked", http.StatusForbidden)
		}
		resp.Header.Set("Location", next)
	}
	for _, h := range dropReply {
		resp.Header.Del(h)
	}
	for k, vs := range resp.Header {
		for _, v := range vs {
			if leaks([]byte(k+": "+v), secrets) {
				return deny("credential_in_reply", http.StatusBadGateway)
			}
		}
	}
	maps.Copy(w.Header(), resp.Header)
	first := true
	start := func() {
		if first {
			w.WriteHeader(resp.StatusCode)
			first = false
		}
	}
	scan := scanner{secrets: secrets}
	buf := make([]byte, 32<<10)
	var total int64
	for {
		n, err := resp.Body.Read(buf)
		total += int64(n)
		safe, leaked := scan.next(buf[:n], err != nil)
		tooBig := total > maxReplyBody || !at.spend(int64(n))
		if leaked || tooBig {
			d := deny("credential_in_reply", http.StatusBadGateway)
			if !leaked {
				d.typ = "reply_too_large"
			}
			if first {
				clear(w.Header())
				return d
			}
			at.event(d.source, d.typ, map[string]any{"host": r.Host})
			panic(http.ErrAbortHandler) // break the connection so the client cannot mistake it for a full reply
		}
		if len(safe) > 0 {
			start()
			if _, werr := w.Write(safe); werr != nil {
				return nil
			}
		}
		if errors.Is(err, io.EOF) {
			start()
			return nil
		}
		if err != nil {
			if first {
				clear(w.Header())
				http.Error(w, "upstream is not available", http.StatusBadGateway)
				return nil
			}
			panic(http.ErrAbortHandler)
		}
	}
}

func (at *attachment) spend(n int64) bool {
	at.mu.Lock()
	defer at.mu.Unlock()
	at.replies += n
	return at.replies <= maxTotalReply
}

// redirect checks where a redirect points. It is never followed here; if the target is allowed the guest gets
// it back and must send a new signed request.
func (at *attachment) redirect(r *http.Request, loc string) (string, bool) {
	u, err := url.Parse(loc)
	if err != nil {
		return "", false
	}
	u = (&url.URL{Scheme: "http", Host: r.Host, Path: r.URL.Path}).ResolveReference(u)
	clean, ok := normalisePath(u)
	if !ok || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return "", false
	}
	if p := u.Port(); p != "" && p != "80" && p != "443" {
		return "", false
	}
	host := strings.ToLower(u.Hostname())
	if at.egress.Match(host, http.MethodGet, clean) == nil {
		return "", false
	}
	u.Scheme, u.Host = "http", host // the guest only ever speaks HTTP to this proxy
	return u.String(), true
}

// forms returns the encodings of a secret that are worth looking for. This is best effort: an upstream that
// wants to leak it can always choose another encoding.
func forms(secret string) [][]byte {
	out := [][]byte{[]byte(secret), []byte(base64.StdEncoding.EncodeToString([]byte(secret)))}
	if q := url.QueryEscape(secret); q != secret {
		out = append(out, []byte(q))
	}
	return out
}

func leaks(b []byte, secrets [][]byte) bool {
	for _, s := range secrets {
		if bytes.Contains(b, s) {
			return true
		}
	}
	return false
}

// scanner looks for secrets across chunk boundaries. It holds back enough bytes that no part of a match is sent.
type scanner struct {
	secrets [][]byte
	held    []byte
}

func (s *scanner) next(b []byte, last bool) (safe []byte, leaked bool) {
	keep := 0
	for _, x := range s.secrets {
		keep = max(keep, len(x)-1)
	}
	all := append(s.held, b...) //nolint:gocritic // held is replaced below
	if leaks(all, s.secrets) {
		return nil, true
	}
	if last {
		s.held = nil
		return all, false
	}
	cut := max(0, len(all)-keep)
	s.held = bytes.Clone(all[cut:])
	return all[:cut], false
}
