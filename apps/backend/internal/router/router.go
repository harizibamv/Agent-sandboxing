// Package router connects routes, middleware and handlers.
package router

import (
	"net/http"
	"strings"

	"agent-sandboxing/backend/internal/auth"
	"agent-sandboxing/backend/internal/handler"
	"agent-sandboxing/backend/internal/lib/ratelimit"
	"agent-sandboxing/backend/internal/middleware"
	"agent-sandboxing/backend/internal/server"

	"github.com/labstack/echo/v4"
	echomw "github.com/labstack/echo/v4/middleware"
)

// Handlers is everything the router serves.
type Handlers struct {
	System *handler.System
	Runs   *handler.Runs
}

// New builds the Echo instance.
func New(s *server.Server, h Handlers, v auth.Verifier, l *ratelimit.Limiter) *echo.Echo {
	e := echo.New()
	e.HideBanner, e.HidePort = true, true
	e.HTTPErrorHandler = middleware.ErrorHandler
	// Do not trust forwarding headers from clients.
	e.IPExtractor = echo.ExtractIPDirect()
	e.Use(middleware.RequestID(), middleware.Observe(s), echomw.Recover(), echomw.Secure())
	if o := s.Config.Server.CORSAllowedOrigins; o != "" {
		e.Use(echomw.CORSWithConfig(echomw.CORSConfig{AllowOrigins: strings.Split(o, ",")}))
	}

	e.GET("/livez", h.System.Live)
	e.GET("/readyz", h.System.Ready)
	e.GET("/openapi.json", h.System.Spec)
	e.GET("/docs", h.System.Docs)

	api := e.Group("/api/v1", middleware.RequireAuth(v), middleware.RateLimit(l, s.Metrics))
	api.POST("/inputs", h.Runs.Upload)
	small := echomw.BodyLimit("64K")
	api.POST("/runs", handler.Handle(http.StatusAccepted, h.Runs.Create), small)
	api.GET("/runs", handler.Handle(http.StatusOK, h.Runs.List))
	api.GET("/runs/:id", handler.Handle(http.StatusOK, h.Runs.Get))
	api.POST("/runs/:id/cancel", handler.Handle(http.StatusAccepted, h.Runs.Cancel), small)
	api.GET("/runs/:id/output", h.Runs.Output)
	api.GET("/runs/:id/events", handler.Handle(http.StatusOK, h.Runs.Events))
	api.GET("/runs/:id/artifacts", handler.Handle(http.StatusOK, h.Runs.Artifacts))
	api.GET("/runs/:id/artifacts/:artifact_id", h.Runs.Download)
	return e
}
