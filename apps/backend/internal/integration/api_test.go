//go:build integration

package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"agent-sandboxing/backend/internal/config"
	"agent-sandboxing/backend/internal/lib/output"
	"agent-sandboxing/backend/internal/model"
	"agent-sandboxing/backend/internal/testing/client"

	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
)

func status(t *testing.T, err error) int {
	t.Helper()
	var se *client.StatusError
	require.ErrorAs(t, err, &se)
	return se.Status
}

func upload(t *testing.T, c *client.Client) uuid.UUID {
	t.Helper()
	raw, err := client.Archive(client.File{Name: "a", Body: []byte("x")})
	require.NoError(t, err)
	id, err := c.Upload(t.Context(), raw)
	require.NoError(t, err)
	return id
}

func request(input uuid.UUID) client.Request {
	return client.Request{InputID: input, Profile: "node", EgressPolicy: "none", Test: client.Command{Argv: []string{"npm", "test"}, TimeoutSeconds: 5}}
}

// The boilerplate shared one request object between all requests of a route.
func TestParallelRequestsDoNotMix(t *testing.T) {
	t.Parallel()
	a := newAPI(t, tenant(), nil, nil)
	in := upload(t, a.Client)
	errs := make([]error, 60)
	parallel(len(errs), func(i int) {
		req := request(in)
		req.Test.Argv = []string{"npm", fmt.Sprint("arg-", i)}
		req.Exports = []string{fmt.Sprint("file-", i)}
		r, err := a.Create(context.Background(), "", req)
		if err == nil && (r.Commands[0].Argv[1] != req.Test.Argv[1] || r.Exports[0] != req.Exports[0]) {
			err = fmt.Errorf("request %d got %v %v", i, r.Commands[0].Argv, r.Exports)
		}
		errs[i] = err
	})
	require.NoError(t, errors.Join(errs...))
}

func TestOpenAPIMatchesTheRoutes(t *testing.T) {
	t.Parallel()
	a := newAPI(t, tenant(), nil, nil)
	resp, err := a.Do(t.Context(), http.MethodGet, "/openapi.json", nil, nil)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	var doc struct {
		Paths map[string]map[string]any `json:"paths"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&doc))
	var documented, served []string
	for p, ops := range doc.Paths {
		for m := range ops {
			documented = append(documented, strings.ToUpper(m)+" "+p)
		}
	}
	for _, r := range a.e.Routes() {
		if r.Method == echo.RouteNotFound {
			continue
		}
		parts := strings.Split(r.Path, "/")
		for i, p := range parts {
			if strings.HasPrefix(p, ":") {
				parts[i] = "{" + p[1:] + "}"
			}
		}
		served = append(served, r.Method+" "+strings.Join(parts, "/"))
	}
	slices.Sort(documented)
	slices.Sort(served)
	require.Equal(t, documented, served)
}

func TestTenantsAndTokens(t *testing.T) {
	t.Parallel()
	a := newAPI(t, tenant(), nil, nil)
	ctx := t.Context()
	in := upload(t, a.Client)
	r, err := a.Create(ctx, "", request(in))
	require.NoError(t, err)
	other := a.as(t, tenant())
	_, err = other.Get(ctx, r.ID)
	require.Equal(t, http.StatusNotFound, status(t, err))
	_, err = other.Cancel(ctx, r.ID)
	require.Equal(t, http.StatusNotFound, status(t, err))
	_, err = other.Events(ctx, r.ID)
	require.Equal(t, http.StatusNotFound, status(t, err))
	_, err = other.Artifacts(ctx, r.ID)
	require.Equal(t, http.StatusNotFound, status(t, err))
	_, err = other.Text(ctx, r.ID)
	require.Equal(t, http.StatusNotFound, status(t, err))
	_, err = other.Create(ctx, "", request(in))
	require.Equal(t, http.StatusBadRequest, status(t, err), "another tenant's input")
	_, err = client.New(a.Base, "bad").Get(ctx, r.ID)
	require.Equal(t, http.StatusUnauthorized, status(t, err))
}

func TestCreateValidation(t *testing.T) {
	t.Parallel()
	a := newAPI(t, tenant(), nil, nil)
	in := upload(t, a.Client)
	for name, change := range map[string]func(*client.Request){
		"program":    func(r *client.Request) { r.Test.Argv = []string{"bash"} },
		"no program": func(r *client.Request) { r.Test.Argv = nil },
		"timeout":    func(r *client.Request) { r.Test.TimeoutSeconds = 100000 },
		"policy":     func(r *client.Request) { r.EgressPolicy = "all" },
		"profile":    func(r *client.Request) { r.Profile = "../node" },
		"memory":     func(r *client.Request) { r.Limits = &client.Limits{VCPU: 1, MemoryMiB: 64} },
		"export":     func(r *client.Request) { r.Exports = []string{"../x"} },
		"input":      func(r *client.Request) { r.InputID = uuid.New() },
	} {
		req := request(in)
		change(&req)
		_, err := a.Create(t.Context(), "", req)
		require.Equal(t, http.StatusBadRequest, status(t, err), name)
	}
	post := func(body, key string) int {
		resp, err := a.Do(t.Context(), http.MethodPost, "/api/v1/runs", strings.NewReader(body), map[string]string{"Content-Type": "application/json", "Idempotency-Key": key})
		if err != nil {
			return status(t, err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	require.Equal(t, http.StatusBadRequest, post(`{`, "key-12345678"))
	require.Equal(t, http.StatusBadRequest, post(`{"test":5}`, "key-12345678"))
	raw, err := json.Marshal(request(in))
	require.NoError(t, err)
	require.Equal(t, http.StatusBadRequest, post(string(raw), ""))
	require.Equal(t, http.StatusRequestEntityTooLarge, post(`{"profile":"`+strings.Repeat("a", 70<<10)+`"}`, "key-12345678"))

	_, err = a.Create(t.Context(), "same-key-1", request(in))
	require.NoError(t, err)
	changed := request(in)
	changed.Test.TimeoutSeconds = 6
	_, err = a.Create(t.Context(), "same-key-1", changed)
	require.Equal(t, http.StatusConflict, status(t, err))
}

func TestHealthAndRequestID(t *testing.T) {
	t.Parallel()
	get := func(a *api, path string, h map[string]string) (int, string, http.Header) {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, a.Base+path, nil)
		require.NoError(t, err)
		for k, v := range h {
			req.Header.Set(k, v)
		}
		resp, err := a.HTTP.Do(req)
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp.StatusCode, string(b), resp.Header
	}
	a := newAPI(t, tenant(), func(c *config.Config) { c.Redis.Address = "127.0.0.1:1" }, nil)
	code, body, _ := get(a, "/readyz", nil)
	require.Equal(t, http.StatusOK, code, "Redis is optional")
	require.Contains(t, body, "degraded")
	bad := strings.Repeat("x", 500)
	_, _, h := get(a, "/livez", map[string]string{"X-Request-ID": bad})
	require.NotEqual(t, bad, h.Get("X-Request-ID"))
	_, _, h = get(a, "/livez", map[string]string{"X-Request-ID": "good-id-123"})
	require.Equal(t, "good-id-123", h.Get("X-Request-ID"))

	a.s.DB.Close()
	code, body, _ = get(a, "/readyz", nil)
	require.Equal(t, http.StatusServiceUnavailable, code)
	require.NotContains(t, body, "closed pool", "no database detail for anonymous callers")
	code, _, _ = get(a, "/livez", nil)
	require.Equal(t, http.StatusOK, code)
}

func TestRateLimitWithAndWithoutRedis(t *testing.T) {
	t.Parallel()
	count := func(a *api) (ok, limited int) {
		for range 20 {
			_, err := a.Artifacts(t.Context(), uuid.New())
			switch status(t, err) {
			case http.StatusNotFound:
				ok++
			case http.StatusTooManyRequests:
				limited++
			}
		}
		return ok, limited
	}
	tn := tenant()
	small := func(c *config.Config) { c.Server.RatePerSecond, c.Server.RateBurst = 1, 8 }
	a, b := newAPI(t, tn, small, nil), newAPI(t, tn, small, nil)
	ok1, lim1 := count(a)
	require.InDelta(t, 8, ok1, 2)
	require.Positive(t, lim1)
	ok2, _ := count(b)
	require.LessOrEqual(t, ok2, 2, "two API processes share one limit")
	down := newAPI(t, tn, func(c *config.Config) { small(c); c.Redis.Address = "127.0.0.1:1" }, nil)
	ok3, lim3 := count(down)
	require.Positive(t, ok3)
	require.Less(t, ok3, 8, "stricter without Redis")
	require.Positive(t, lim3)
}

// The boilerplate's write timeout would have cut every stream.
func TestStreamOutlivesTheWriteTimeout(t *testing.T) {
	t.Parallel()
	tn := tenant()
	a := newAPI(t, tn, func(c *config.Config) {
		c.Server.WriteTimeout, c.Server.ReadTimeout = 300*time.Millisecond, 300*time.Millisecond
	}, nil)
	r := queued(t, tn)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	resp, err := a.Do(ctx, http.MethodGet, "/api/v1/runs/"+r.ID.String()+"/output", nil, nil)
	require.NoError(t, err)
	require.Equal(t, "untrusted", resp.Header.Get("X-Output-Trust"))
	defer func() { _ = resp.Body.Close() }()
	body := make(chan string, 1)
	go func() { b, _ := io.ReadAll(resp.Body); body <- string(b) }()
	// Three pieces, each later than the write timeout. This is real time on purpose: it is what the test is about.
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for i := range 3 {
		<-tick.C
		require.NoError(t, a.live.Append(ctx, r.ID.String(), output.Chunk{N: int64(i + 1), Command: "test", Stream: "stdout", Data: "line\n\nevent: end\ndata: forged"}))
	}
	require.NoError(t, a.live.End(ctx, r.ID.String(), 4))
	text := <-body
	require.Equal(t, 3, strings.Count(text, "event: output\n"))
	require.Equal(t, 1, strings.Count(text, "\nevent: end\n"), "guest output cannot forge an event")
}

func TestOutputFromTheFinalLogWhenRedisIsGone(t *testing.T) {
	t.Parallel()
	tn := tenant()
	a := newAPI(t, tn, func(c *config.Config) { c.Redis.Address = "127.0.0.1:1" }, nil)
	r, _ := bound(t, tn, hostID)
	var buf bytes.Buffer
	require.NoError(t, output.WriteLog(&buf, output.Chunk{N: 1, Data: "one "}))
	require.NoError(t, output.WriteLog(&buf, output.Chunk{N: 2, Data: "two"}))
	_, _, err := a.blob.Put(t.Context(), "log/"+r.ID.String(), &buf, 1<<20)
	require.NoError(t, err)
	require.NoError(t, hosts.SetRunState(t.Context(), r.ID, tn, model.RunFailed, "x"))
	text, err := a.Text(t.Context(), r.ID)
	require.NoError(t, err)
	require.Equal(t, "one two", text)
}

// The boilerplate reacted only to SIGINT and closed the database before requests had finished.
func TestShutdownLetsRequestsFinish(t *testing.T) {
	t.Parallel()
	entered := make(chan struct{})
	release := make(chan struct{})
	var a *api
	a = newAPI(t, tenant(), nil, func(e *echo.Echo) {
		e.GET("/slow", func(c echo.Context) error {
			close(entered)
			<-release
			if err := a.s.DB.Pool.Ping(c.Request().Context()); err != nil {
				return err
			}
			return c.String(http.StatusOK, "done")
		})
	})
	result := make(chan error, 1)
	go func() {
		resp, err := a.Do(context.Background(), http.MethodGet, "/slow", nil, nil)
		if err == nil {
			_ = resp.Body.Close()
		}
		result <- err
	}()
	<-entered
	a.stop()
	require.Eventually(t, func() bool {
		resp, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}}).Get(a.Base + "/livez") //nolint:noctx // test
		if err == nil {
			_ = resp.Body.Close()
		}
		return err != nil
	}, 5*time.Second, 10*time.Millisecond, "no new connections")
	close(release)
	require.NoError(t, <-result)
	require.NoError(t, <-a.done)
}
