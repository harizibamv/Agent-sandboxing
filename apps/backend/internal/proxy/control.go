package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"agent-sandboxing/backend/internal/model"
)

const (
	controlTimeout = 3 * time.Second
	maxControlBody = 1 << 20
)

type controlReply struct {
	Events []model.SecurityEvent `json:"events,omitempty"`
	IDs    []string              `json:"ids,omitempty"`
	Error  string                `json:"error,omitempty"`
}

type idBody struct {
	SandboxID string `json:"sandbox_id"`
}

// ControlHandler serves hostd and the reaper over a Unix socket that only root and the proxy's user can open.
func (p *Proxy) ControlHandler() http.Handler {
	mux := http.NewServeMux()
	handle := func(route string, fn func(ctx context.Context, raw []byte) (controlReply, error)) {
		mux.HandleFunc("POST "+route, func(w http.ResponseWriter, r *http.Request) {
			raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxControlBody))
			var out controlReply
			if err == nil {
				out, err = fn(r.Context(), raw)
			}
			w.Header().Set("Content-Type", "application/json")
			switch {
			case errors.Is(err, ErrNotAttached):
				w.WriteHeader(http.StatusNotFound)
			case err != nil:
				w.WriteHeader(http.StatusUnprocessableEntity)
				out.Error = err.Error()
			}
			_ = json.NewEncoder(w).Encode(out)
		})
	}
	withID := func(fn func(string) (controlReply, error)) func(context.Context, []byte) (controlReply, error) {
		return func(_ context.Context, raw []byte) (controlReply, error) {
			var b idBody
			if err := json.Unmarshal(raw, &b); err != nil || b.SandboxID == "" {
				return controlReply{}, errors.New("sandbox_id is required")
			}
			return fn(b.SandboxID)
		}
	}
	handle("/attach", func(ctx context.Context, raw []byte) (controlReply, error) {
		var a Attach
		if err := json.Unmarshal(raw, &a); err != nil {
			return controlReply{}, errors.New("invalid body")
		}
		return controlReply{}, p.Attach(ctx, a)
	})
	handle("/renew", withID(func(id string) (controlReply, error) {
		ev, err := p.Renew(id)
		return controlReply{Events: ev}, err
	}))
	handle("/detach", withID(func(id string) (controlReply, error) { return controlReply{Events: p.Detach(id)}, nil }))
	handle("/list", func(context.Context, []byte) (controlReply, error) { return controlReply{IDs: p.Attached()}, nil })
	return mux
}

// Client talks to the proxy process.
type Client struct{ http *http.Client }

// NewClient connects to the control socket.
func NewClient(socket string) *Client {
	d := net.Dialer{Timeout: controlTimeout}
	return &Client{http: &http.Client{Timeout: controlTimeout, Transport: &http.Transport{
		DialContext:     func(ctx context.Context, _, _ string) (net.Conn, error) { return d.DialContext(ctx, "unix", socket) },
		MaxIdleConns:    4,
		IdleConnTimeout: 10 * time.Second,
	}}}
}

func (c *Client) call(ctx context.Context, route string, body any) (controlReply, error) {
	var out controlReply
	raw, err := json.Marshal(body)
	if err != nil {
		return out, fmt.Errorf("encode: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://proxy"+route, bytes.NewReader(raw))
	if err != nil {
		return out, fmt.Errorf("proxy %s: %w", route, err)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return out, fmt.Errorf("proxy %s: %w", route, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxControlBody)).Decode(&out); err != nil {
		return out, fmt.Errorf("proxy %s: %w", route, err)
	}
	if resp.StatusCode == http.StatusNotFound {
		return out, ErrNotAttached
	}
	if resp.StatusCode != http.StatusOK {
		return out, fmt.Errorf("proxy %s: %s", route, out.Error)
	}
	return out, nil
}

func (c *Client) Attach(ctx context.Context, a Attach) error {
	_, err := c.call(ctx, "/attach", a)
	return err
}

func (c *Client) Renew(ctx context.Context, id string) ([]model.SecurityEvent, error) {
	r, err := c.call(ctx, "/renew", idBody{id})
	return r.Events, err
}

// Detach returns only after the proxy confirmed that access has ended.
func (c *Client) Detach(ctx context.Context, id string) ([]model.SecurityEvent, error) {
	r, err := c.call(ctx, "/detach", idBody{id})
	return r.Events, err
}

func (c *Client) List(ctx context.Context) ([]string, error) {
	r, err := c.call(ctx, "/list", struct{}{})
	return r.IDs, err
}
