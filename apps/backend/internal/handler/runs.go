package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"agent-sandboxing/backend/internal/errs"
	"agent-sandboxing/backend/internal/lib/output"
	"agent-sandboxing/backend/internal/middleware"
	"agent-sandboxing/backend/internal/model"
	"agent-sandboxing/backend/internal/sandbox"
	"agent-sandboxing/backend/internal/server"
	"agent-sandboxing/backend/internal/service"
	"agent-sandboxing/backend/internal/validation"

	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
)

const (
	maxArgs       = 64
	maxArgBytes   = 4096
	maxTimeout    = 600
	maxExports    = 16
	maxExportPath = 256
	defaultPage   = 20
	maxPage       = 100
	maxStreams    = 200
	streamBlock   = time.Second
	streamWrite   = 10 * time.Second
	keepAlive     = 15 * time.Second
)

var idemRe = regexp.MustCompile(`^[A-Za-z0-9_-]{8,128}$`)

// Runs serves the run routes.
type Runs struct {
	svc     *service.Runs
	live    *output.Live
	streams chan struct{}
}

func NewRuns(svc *service.Runs, live *output.Live) *Runs {
	return &Runs{svc: svc, live: live, streams: make(chan struct{}, maxStreams)}
}

type command struct {
	Argv           []string `json:"argv"`
	TimeoutSeconds int      `json:"timeout_seconds"`
}

type limits struct {
	VCPU      int `json:"vcpu"`
	MemoryMiB int `json:"memory_mib"`
}

type createRunRequest struct {
	InputID      string   `json:"input_id"`
	Profile      string   `json:"profile"`
	EgressPolicy string   `json:"egress_policy"`
	Install      *command `json:"install"`
	Test         command  `json:"test"`
	Limits       limits   `json:"limits"`
	Exports      []string `json:"exports"`
}

func (r *createRunRequest) Validate() error {
	var bad validation.CustomValidationErrors
	check := func(ok bool, field, msg string) {
		if !ok {
			bad = append(bad, validation.CustomValidationError{Field: field, Message: msg})
		}
	}
	if r.Limits == (limits{}) {
		r.Limits = limits{VCPU: 1, MemoryMiB: 256}
	}
	_, err := uuid.Parse(r.InputID)
	check(err == nil, "input_id", "must be a valid UUID")
	check(r.Limits.VCPU >= 1 && r.Limits.VCPU <= 2, "limits.vcpu", "must be 1 or 2")
	check(r.Limits.MemoryMiB >= sandbox.MinMemoryMiB && r.Limits.MemoryMiB <= 4096, "limits.memory_mib", "must be between 256 and 4096")
	if r.Install != nil {
		r.Install.check("install", check)
	}
	r.Test.check("test", check)
	check(len(r.Exports) <= maxExports, "exports", "must not have more than 16 paths")
	seen := map[string]bool{}
	for _, p := range r.Exports {
		check(validExport(p) && !seen[p], "exports", "must be unique relative paths without .. or special characters")
		seen[p] = true
	}
	if len(bad) > 0 {
		return bad
	}
	return nil
}

func (c command) check(field string, check func(bool, string, string)) {
	size := 0
	clean := true
	for _, a := range c.Argv {
		size += len(a)
		clean = clean && utf8.ValidString(a) && !strings.ContainsRune(a, 0)
	}
	check(len(c.Argv) >= 1 && len(c.Argv) <= maxArgs && size <= maxArgBytes && clean, field+".argv", "must have 1 to 64 arguments and at most 4096 bytes")
	check(c.TimeoutSeconds >= 1 && c.TimeoutSeconds <= maxTimeout, field+".timeout_seconds", "must be between 1 and 600")
}

// validExport is a first check for a clear error message. The real protection is the artifact gate.
func validExport(p string) bool {
	return p != "" && len(p) <= maxExportPath && utf8.ValidString(p) && !strings.HasPrefix(p, "/") &&
		path.Clean(p) == p && p != "." && p != ".." && !strings.HasPrefix(p, "../") && !strings.ContainsFunc(p, func(r rune) bool { return r < 0x20 || r == '\\' || r == 0x7f })
}

// Upload stores a .tar.gz sent as the raw request body.
func (h *Runs) Upload(c echo.Context) error {
	if t, _, _ := mime.ParseMediaType(c.Request().Header.Get(echo.HeaderContentType)); t != "application/gzip" { //nolint:errcheck // empty on error
		return echo.NewHTTPError(http.StatusUnsupportedMediaType)
	}
	if c.Request().ContentLength > service.MaxInputBytes {
		return errs.NewTooLargeError("The archive is larger than 20 MiB")
	}
	in, err := h.svc.SaveInput(c.Request().Context(), middleware.Identity(c), c.Request().Body)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusCreated, in)
}

// Create queues a run.
func (h *Runs) Create(c echo.Context, req *createRunRequest) (*model.Run, error) {
	key := c.Request().Header.Get("Idempotency-Key")
	if !idemRe.MatchString(key) {
		return nil, errs.NewBadRequestError("The Idempotency-Key header must have 8 to 128 letters, digits, - or _", true, nil, nil, nil)
	}
	spec := service.RunSpec{
		InputID: uuid.MustParse(req.InputID), Profile: req.Profile, EgressPolicy: req.EgressPolicy,
		Test: service.CommandSpec(req.Test), VCPU: req.Limits.VCPU, MemoryMiB: req.Limits.MemoryMiB, Exports: req.Exports,
	}
	if req.Install != nil {
		install := service.CommandSpec(*req.Install)
		spec.Install = &install
	}
	run, created, err := h.svc.Create(c.Request().Context(), middleware.Identity(c), key, spec)
	if err != nil {
		return nil, err
	}
	if !created {
		c.Response().Header().Set("Idempotent-Replay", "true")
	}
	c.Response().Header().Set("Location", "/api/v1/runs/"+run.ID.String())
	return run, nil
}

type runRequest struct {
	ID string `param:"id" json:"-"`
	id uuid.UUID
}

func (r *runRequest) Validate() (err error) {
	if r.id, err = uuid.Parse(r.ID); err != nil {
		return validation.CustomValidationErrors{{Field: "id", Message: "must be a valid UUID"}}
	}
	return nil
}

type pageRequest struct {
	ID     string `param:"id" json:"-"`
	Cursor string `query:"cursor" json:"-"`
	Limit  int    `query:"limit" json:"-"`
	cursor *uuid.UUID
}

func (r *pageRequest) Validate() error {
	if r.Limit == 0 {
		r.Limit = defaultPage
	}
	if r.Limit < 1 || r.Limit > maxPage {
		return validation.CustomValidationErrors{{Field: "limit", Message: "must be between 1 and 100"}}
	}
	if r.Cursor != "" {
		id, err := uuid.Parse(r.Cursor)
		if err != nil {
			return validation.CustomValidationErrors{{Field: "cursor", Message: "is invalid"}}
		}
		r.cursor = &id
	}
	return nil
}

type page[T any] struct {
	Items      []T    `json:"items"`
	NextCursor string `json:"next_cursor,omitempty"`
}

func newPage[T any](items []T, limit int, id func(T) uuid.UUID) page[T] {
	p := page[T]{Items: items}
	if items == nil {
		p.Items = []T{}
	}
	if len(items) == limit {
		p.NextCursor = id(items[len(items)-1]).String()
	}
	return p
}

func (h *Runs) List(c echo.Context, req *pageRequest) (page[*model.Run], error) {
	runs, err := h.svc.List(c.Request().Context(), middleware.Identity(c), req.cursor, req.Limit)
	return newPage(runs, req.Limit, func(r *model.Run) uuid.UUID { return r.ID }), err
}

func (h *Runs) Get(c echo.Context, req *runRequest) (*model.Run, error) {
	return h.svc.Get(c.Request().Context(), middleware.Identity(c), req.id)
}

func (h *Runs) Cancel(c echo.Context, req *runRequest) (*model.Run, error) {
	return h.svc.Cancel(c.Request().Context(), middleware.Identity(c), req.id)
}

func (h *Runs) Events(c echo.Context, req *pageRequest) (page[model.Event], error) {
	id, err := uuid.Parse(req.ID)
	if err != nil {
		return page[model.Event]{}, errs.NewNotFoundError("Run not found", true, nil)
	}
	events, err := h.svc.Events(c.Request().Context(), middleware.Identity(c), id, req.cursor, req.Limit)
	return newPage(events, req.Limit, func(e model.Event) uuid.UUID { return e.ID }), err
}

func (h *Runs) Artifacts(c echo.Context, req *runRequest) (page[model.Artifact], error) {
	list, err := h.svc.Artifacts(c.Request().Context(), middleware.Identity(c), req.id)
	return newPage(list, -1, func(a model.Artifact) uuid.UUID { return a.ID }), err
}

// Download sends one accepted artifact. Headers stop a browser from running it.
func (h *Runs) Download(c echo.Context) error {
	runID, err1 := uuid.Parse(c.Param("id"))
	artID, err2 := uuid.Parse(c.Param("artifact_id"))
	if err1 != nil || err2 != nil {
		return errs.NewNotFoundError("Artifact not found", true, nil)
	}
	a, r, err := h.svc.OpenArtifact(c.Request().Context(), middleware.Identity(c), runID, artID)
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	hd := c.Response().Header()
	hd.Set("X-Artifact-Trust", a.Trust)
	hd.Set("X-Artifact-SHA256", a.SHA256)
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	hd.Set(echo.HeaderContentDisposition, `attachment; filename="`+a.ID.String()+`"`)
	return c.Stream(http.StatusOK, echo.MIMEOctetStream, r)
}

// Output streams the run's output as server-sent events. The data is untrusted text.
func (h *Runs) Output(c echo.Context) error {
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		return errs.NewNotFoundError("Run not found", true, nil)
	}
	ident := middleware.Identity(c)
	if _, err := h.svc.Get(c.Request().Context(), ident, id); err != nil {
		return err
	}
	after := int64(0)
	if last := c.Request().Header.Get("Last-Event-ID"); last != "" {
		if after, err = strconv.ParseInt(last, 10, 64); err != nil || after < 0 {
			return errs.NewBadRequestError("Last-Event-ID is invalid", true, nil, nil, nil)
		}
	}
	select {
	case h.streams <- struct{}{}:
		defer func() { <-h.streams }()
	default:
		return errs.NewUnavailableError("Too many open streams. Try again later")
	}

	s := newSSE(c)
	ctx := c.Request().Context()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-server.Stopping(ctx):
			return nil // the client reconnects with Last-Event-ID
		default:
		}
		// Read the state first: if it is final, everything was written before this point.
		run, err := h.svc.Get(ctx, ident, id)
		if err != nil {
			return s.fail(c, err)
		}
		chunks, ended, liveErr := h.live.Read(ctx, id.String(), after, streamBlock)
		for _, ch := range chunks {
			if err := s.chunk(ch); err != nil {
				return nil //nolint:nilerr // the client went away
			}
			after = ch.N
		}
		if !ended && run.State.Terminal() && len(chunks) == 0 {
			// Redis lost the stream or it expired: use the final log.
			if err := h.replay(ctx, s, id, after); err != nil {
				return s.fail(c, err)
			}
			ended = true
		}
		if ended {
			_ = s.send("end", "", `{}`)
			return nil
		}
		if len(chunks) == 0 {
			if err := s.idle(); err != nil {
				return nil //nolint:nilerr // the client went away
			}
		}
		if liveErr != nil && !pause(ctx, streamBlock) {
			return nil
		}
	}
}

func (h *Runs) replay(ctx context.Context, s *sse, id uuid.UUID, after int64) error {
	r, err := h.svc.OpenLog(ctx, id)
	if err != nil {
		return nil //nolint:nilerr // no log was kept: the stream simply ends
	}
	defer func() { _ = r.Close() }()
	return output.ReadLog(r, after, s.chunk)
}

func pause(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// sse writes server-sent events. It moves the write deadline before every message, so the server's
// WriteTimeout still protects every other route.
type sse struct {
	w    *echo.Response
	rc   *http.ResponseController
	last time.Time
}

func newSSE(c echo.Context) *sse {
	w := c.Response()
	hd := w.Header()
	hd.Set(echo.HeaderContentType, "text/event-stream")
	hd.Set("Cache-Control", "no-store")
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("X-Output-Trust", "untrusted")
	s := &sse{w: w, rc: http.NewResponseController(w), last: time.Now()}
	_ = s.rc.SetReadDeadline(time.Time{}) // the request was read; an old deadline would cancel the stream
	_ = s.rc.SetWriteDeadline(time.Now().Add(streamWrite))
	w.WriteHeader(http.StatusOK)
	return s
}

func (s *sse) send(event, id, data string) error {
	_ = s.rc.SetWriteDeadline(time.Now().Add(streamWrite))
	s.last = time.Now()
	if id != "" {
		id = "id: " + id + "\n"
	}
	// data is always JSON on one line, so guest output cannot forge an event.
	if _, err := fmt.Fprintf(s.w, "event: %s\n%sdata: %s\n\n", event, id, data); err != nil {
		return fmt.Errorf("write event: %w", err)
	}
	return s.rc.Flush()
}

func (s *sse) chunk(ch output.Chunk) error {
	raw, err := json.Marshal(ch)
	if err != nil {
		return fmt.Errorf("encode chunk: %w", err)
	}
	return s.send("output", strconv.FormatInt(ch.N, 10), string(raw))
}

func (s *sse) idle() error {
	if time.Since(s.last) < keepAlive {
		return nil
	}
	return s.send("ping", "", "{}")
}

func (s *sse) fail(c echo.Context, err error) error {
	if errors.Is(err, context.Canceled) {
		return nil
	}
	middleware.Logger(c).Error().Err(err).Msg("output stream failed")
	_ = s.send("error", "", `{"message":"stream interrupted"}`)
	return nil
}
