// Package logger builds the structured logger.
package logger

import (
	"context"
	"io"
	"os"
	"time"

	"agent-sandboxing/backend/internal/config"

	"github.com/rs/zerolog"
	"go.opentelemetry.io/otel/trace"
)

// New returns a JSON logger. Callers must never log secrets, tokens, guest output or personal data.
func New(cfg *config.Config, component string) *zerolog.Logger {
	return NewTo(os.Stderr, cfg.Primary.LogLevel, component)
}

// NewTo writes to w.
func NewTo(w io.Writer, level, component string) *zerolog.Logger {
	parsed, err := zerolog.ParseLevel(level)
	if err != nil {
		parsed = zerolog.InfoLevel
	}
	zerolog.TimeFieldFormat = time.RFC3339Nano
	l := zerolog.New(w).Level(parsed).With().Timestamp().Str("component", component).Logger()
	return &l
}

// WithTrace adds the trace ID in ctx, if there is one.
func WithTrace(ctx context.Context, l zerolog.Logger) zerolog.Logger {
	if sc := trace.SpanContextFromContext(ctx); sc.HasTraceID() {
		return l.With().Str("trace_id", sc.TraceID().String()).Logger()
	}
	return l
}
