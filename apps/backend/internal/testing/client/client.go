// Package client is a small API client for the demo, the end-to-end tests and the load generator.
package client

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"agent-sandboxing/backend/internal/lib/clock"
	"agent-sandboxing/backend/internal/lib/output"
	"agent-sandboxing/backend/internal/model"

	"github.com/google/uuid"
)

// Client calls the API with one token.
type Client struct {
	Base  string
	Token string
	HTTP  *http.Client
}

// New returns a client. Streams are limited by their context, all other calls by a timeout.
func New(base, token string) *Client {
	return &Client{Base: strings.TrimSuffix(base, "/"), Token: token, HTTP: &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 64, ResponseHeaderTimeout: 30 * time.Second}}}
}

// StatusError is a reply other than 2xx.
type StatusError struct {
	Status int
	Body   string
}

func (e *StatusError) Error() string { return fmt.Sprintf("status %d: %s", e.Status, e.Body) }

// Do sends one request and returns the open response if it succeeded.
func (c *Client) Do(ctx context.Context, method, path string, body io.Reader, header map[string]string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.Base+path, body)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, path, err)
	}
	if resp.StatusCode >= http.StatusBadRequest {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
		return nil, &StatusError{resp.StatusCode, string(raw)}
	}
	return resp, nil
}

func call[T any](ctx context.Context, c *Client, method, path string, body io.Reader, header map[string]string) (T, error) {
	var out T
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	resp, err := c.Do(ctx, method, path, body, header)
	if err != nil {
		return out, err
	}
	defer func() { _ = resp.Body.Close() }()
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return out, fmt.Errorf("decode reply: %w", err)
	}
	return out, nil
}

// File is one entry of an input archive.
type File struct {
	Name string
	Body []byte
	Mode int64
}

// Archive builds a .tar.gz.
func Archive(files ...File) ([]byte, error) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, f := range files {
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: f.Name, Mode: max(f.Mode, 0o644), Size: int64(len(f.Body))}); err != nil {
			return nil, fmt.Errorf("archive: %w", err)
		}
		if _, err := tw.Write(f.Body); err != nil {
			return nil, fmt.Errorf("archive: %w", err)
		}
	}
	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("archive: %w", err)
	}
	if err := gz.Close(); err != nil {
		return nil, fmt.Errorf("archive: %w", err)
	}
	return buf.Bytes(), nil
}

// Upload stores an archive.
func (c *Client) Upload(ctx context.Context, archive []byte) (uuid.UUID, error) {
	in, err := call[model.Input](ctx, c, http.MethodPost, "/api/v1/inputs", bytes.NewReader(archive), map[string]string{"Content-Type": "application/gzip"})
	return in.ID, err
}

// Command and Request mirror the request body.
type Command struct {
	Argv           []string `json:"argv"`
	TimeoutSeconds int      `json:"timeout_seconds"`
}

type Limits struct {
	VCPU      int `json:"vcpu"`
	MemoryMiB int `json:"memory_mib"`
}

type Request struct {
	InputID      uuid.UUID `json:"input_id"`
	Profile      string    `json:"profile"`
	EgressPolicy string    `json:"egress_policy"`
	Install      *Command  `json:"install,omitempty"`
	Test         Command   `json:"test"`
	Limits       *Limits   `json:"limits,omitempty"`
	Exports      []string  `json:"exports,omitempty"`
}

// Create queues a run. An empty key makes a new one.
func (c *Client) Create(ctx context.Context, key string, r Request) (*model.Run, error) {
	if key == "" {
		key = clock.NewID().String()
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, fmt.Errorf("encode: %w", err)
	}
	return call[*model.Run](ctx, c, http.MethodPost, "/api/v1/runs", bytes.NewReader(raw), map[string]string{"Content-Type": "application/json", "Idempotency-Key": key})
}

// Get returns one run.
func (c *Client) Get(ctx context.Context, id uuid.UUID) (*model.Run, error) {
	return call[*model.Run](ctx, c, http.MethodGet, "/api/v1/runs/"+id.String(), nil, nil)
}

// Cancel asks for the run to stop.
func (c *Client) Cancel(ctx context.Context, id uuid.UUID) (*model.Run, error) {
	return call[*model.Run](ctx, c, http.MethodPost, "/api/v1/runs/"+id.String()+"/cancel", nil, nil)
}

type items[T any] struct {
	Items []T `json:"items"`
}

// Events returns the first 100 events.
func (c *Client) Events(ctx context.Context, id uuid.UUID) ([]model.Event, error) {
	p, err := call[items[model.Event]](ctx, c, http.MethodGet, "/api/v1/runs/"+id.String()+"/events?limit=100", nil, nil)
	return p.Items, err
}

// Artifacts lists exports and rejections.
func (c *Client) Artifacts(ctx context.Context, id uuid.UUID) ([]model.Artifact, error) {
	p, err := call[items[model.Artifact]](ctx, c, http.MethodGet, "/api/v1/runs/"+id.String()+"/artifacts", nil, nil)
	return p.Items, err
}

// WaitEvent polls until the run has an event of this type.
func (c *Client) WaitEvent(ctx context.Context, id uuid.UUID, typ string) ([]model.Event, error) {
	return poll(ctx, func() ([]model.Event, bool, error) {
		ev, err := c.Events(ctx, id)
		for _, e := range ev {
			if e.Type == typ {
				return ev, true, nil
			}
		}
		return ev, false, err
	})
}

// Wait polls until ok accepts the run.
func (c *Client) Wait(ctx context.Context, id uuid.UUID, ok func(*model.Run) bool) (*model.Run, error) {
	return poll(ctx, func() (*model.Run, bool, error) {
		r, err := c.Get(ctx, id)
		return r, err == nil && ok(r), err
	})
}

// Finished is a condition for Wait.
func Finished(r *model.Run) bool { return r.State.Terminal() }

const pollEvery = 100 * time.Millisecond

func poll[T any](ctx context.Context, fn func() (T, bool, error)) (T, error) {
	t := time.NewTicker(pollEvery)
	defer t.Stop()
	for {
		v, done, err := fn()
		if done || (err != nil && ctx.Err() == nil) {
			return v, err
		}
		select {
		case <-ctx.Done():
			return v, fmt.Errorf("waiting: %w", ctx.Err())
		case <-t.C:
		}
	}
}

// Output follows the stream to its end. It connects again after an interruption.
func (c *Client) Output(ctx context.Context, id uuid.UUID, fn func(output.Chunk)) error {
	last := ""
	for {
		ended, err := c.stream(ctx, id, &last, fn)
		if ended || err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(pollEvery):
		}
	}
}

func (c *Client) stream(ctx context.Context, id uuid.UUID, last *string, fn func(output.Chunk)) (bool, error) {
	resp, err := c.Do(ctx, http.MethodGet, "/api/v1/runs/"+id.String()+"/output", nil, map[string]string{"Last-Event-ID": *last})
	if err != nil {
		return false, err
	}
	defer func() { _ = resp.Body.Close() }()
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(nil, 1<<20)
	event := ""
	for sc.Scan() {
		key, value, _ := strings.Cut(sc.Text(), ": ")
		switch key {
		case "event":
			event = value
			if event == "end" {
				return true, nil
			}
		case "id":
			*last = value
		case "data":
			if event == "output" {
				var ch output.Chunk
				if err := json.Unmarshal([]byte(value), &ch); err != nil {
					return false, fmt.Errorf("decode chunk: %w", err)
				}
				fn(ch)
			}
		}
	}
	return false, nil
}

// Text returns the whole output of a finished run.
func (c *Client) Text(ctx context.Context, id uuid.UUID) (string, error) {
	var b strings.Builder
	err := c.Output(ctx, id, func(ch output.Chunk) { b.WriteString(ch.Data) })
	return b.String(), err
}
