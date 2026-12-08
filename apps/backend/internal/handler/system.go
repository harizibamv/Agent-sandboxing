package handler

import (
	"context"
	_ "embed"
	"net/http"
	"time"

	"agent-sandboxing/backend/internal/middleware"
	"agent-sandboxing/backend/internal/server"

	"github.com/labstack/echo/v4"
)

//go:embed static/openapi.json
var openAPI []byte

//go:embed static/docs.html
var docsPage []byte

const readyTimeout = 2 * time.Second

// OpenAPI returns the embedded document.
func OpenAPI() []byte { return openAPI }

// System serves health and documentation.
type System struct{ s *server.Server }

func NewSystem(s *server.Server) *System { return &System{s: s} }

// Live says only that the process runs. A slow database must not restart healthy processes.
func (h *System) Live(c echo.Context) error {
	return c.JSON(http.StatusOK, map[string]string{"status": "ok"})
}

// Ready checks PostgreSQL. Redis is optional, so its loss is reported but does not fail the check.
func (h *System) Ready(c echo.Context) error {
	ctx, cancel := context.WithTimeout(c.Request().Context(), readyTimeout)
	defer cancel()
	out := map[string]string{"status": "ready", "database": "ok", "redis": "ok"}
	code := http.StatusOK
	if err := h.s.Redis.Ping(ctx).Err(); err != nil {
		middleware.Logger(c).Warn().Err(err).Msg("redis is not reachable")
		out["redis"] = "degraded"
	}
	if err := h.s.DB.Pool.Ping(ctx); err != nil {
		middleware.Logger(c).Error().Err(err).Msg("database is not reachable")
		out["status"], out["database"] = "not_ready", "unavailable" // the detail stays in the log
		code = http.StatusServiceUnavailable
	}
	return c.JSON(code, out)
}

func (h *System) Spec(c echo.Context) error { return c.JSONBlob(http.StatusOK, openAPI) }

// Docs is a small page served from the binary. It loads nothing from a CDN.
func (h *System) Docs(c echo.Context) error {
	c.Response().Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'")
	return c.HTMLBlob(http.StatusOK, docsPage)
}
