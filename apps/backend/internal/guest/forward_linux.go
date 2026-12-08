package guest

import (
	"context"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"agent-sandboxing/backend/internal/capability"
)

// ForwarderAddr is what http_proxy points to inside the sandbox.
const ForwarderAddr = "127.0.0.1:3128"

// forwarder signs requests for tools that cannot do it themselves. Hostile code may use it too. That gives it
// nothing new: the capability works only through this sandbox's link and only for destinations already allowed.
type forwarder struct {
	seq atomic.Uint64

	mu        sync.RWMutex
	gateway   string
	key       []byte
	transport *http.Transport
}

func newForwarder() (*forwarder, error) {
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp4", ForwarderAddr)
	if err != nil {
		return nil, fmt.Errorf("start forwarder: %w", err)
	}
	f := &forwarder{}
	srv := &http.Server{Handler: f, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	return f, nil
}

func (f *forwarder) configure(gateway string, key []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gateway, f.key = gateway, key
	f.transport = &http.Transport{
		Proxy:              http.ProxyURL(&url.URL{Scheme: "http", Host: gateway}),
		DialContext:        (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		DisableCompression: true, MaxIdleConnsPerHost: 8, IdleConnTimeout: 10 * time.Second, ResponseHeaderTimeout: 65 * time.Second,
	}
}

func (f *forwarder) configured() bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.transport != nil
}

func (f *forwarder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.RLock()
	gateway, key, transport := f.gateway, f.key, f.transport
	f.mu.RUnlock()
	if transport == nil {
		http.Error(w, "the network is off", http.StatusServiceUnavailable)
		return
	}
	seq := f.seq.Add(1)
	uri := r.URL.RequestURI()
	if r.Method == http.MethodConnect {
		uri = r.Host
	}
	sig := capability.Sign(key, r.Method, r.Host, uri, seq)
	if r.Method == http.MethodConnect {
		status, err := connect(r.Context(), gateway, r.Host, seq, sig)
		if err != nil {
			status = http.StatusBadGateway
		}
		http.Error(w, "CONNECT is not available", status)
		return
	}
	out := r.Clone(r.Context())
	out.RequestURI = ""
	if out.URL.Host == "" { // a tool that uses the forwarder as a plain server
		out.URL.Scheme, out.URL.Host = "http", r.Host
	}
	if out.ContentLength == 0 {
		out.Body = http.NoBody
	}
	out.Header.Del("Proxy-Connection")
	out.Header.Set(capability.HeaderSeq, strconv.FormatUint(seq, 10))
	out.Header.Set(capability.HeaderSignature, sig)
	resp, err := transport.RoundTrip(out)
	if err != nil {
		http.Error(w, "the gateway did not answer", http.StatusBadGateway)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	maps.Copy(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	if _, err := io.Copy(w, resp.Body); err != nil {
		panic(http.ErrAbortHandler)
	}
}

// connect passes the attempt on so that the proxy can refuse and record it.
func connect(ctx context.Context, gateway, host string, seq uint64, sig string) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tr := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", gateway)
	}}
	req := (&http.Request{Method: http.MethodConnect, URL: &url.URL{Scheme: "http", Host: host, Opaque: host}, Host: host,
		Header: http.Header{capability.HeaderSeq: {strconv.FormatUint(seq, 10)}, capability.HeaderSignature: {sig}}}).WithContext(ctx)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return 0, err
	}
	return resp.StatusCode, resp.Body.Close()
}
