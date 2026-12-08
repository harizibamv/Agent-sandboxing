// Package middleware holds the Echo middleware.
package middleware

import (
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"agent-sandboxing/backend/internal/auth"
	"agent-sandboxing/backend/internal/errs"
	"agent-sandboxing/backend/internal/lib/clock"
	"agent-sandboxing/backend/internal/lib/ratelimit"
	"agent-sandboxing/backend/internal/lib/telemetry"
	"agent-sandboxing/backend/internal/logger"
	"agent-sandboxing/backend/internal/server"
	"agent-sandboxing/backend/internal/sqlerr"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/labstack/echo/v4"
	"github.com/rs/zerolog"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

const (
	requestIDHeader = "X-Request-ID"
	requestIDKey    = "request_id"
	loggerKey       = "logger"
	identityKey     = "identity"
)

var requestIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)

// RequestID keeps a client's ID only if it is short and safe to log; otherwise it makes a new one.
func RequestID() echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			id := c.Request().Header.Get(requestIDHeader)
			if !requestIDRe.MatchString(id) {
				id = clock.NewID().String()
			}
			c.Set(requestIDKey, id)
			c.Response().Header().Set(requestIDHeader, id)
			return next(c)
		}
	}
}

// Observe adds the trace, the request logger and the metrics.
func Observe(s *server.Server) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			start := time.Now()
			req := c.Request()
			ctx := otel.GetTextMapPropagator().Extract(req.Context(), propagation.HeaderCarrier(req.Header))
			ctx, span := telemetry.Tracer().Start(ctx, req.Method+" "+c.Path(), trace.WithSpanKind(trace.SpanKindServer))
			defer span.End()
			c.SetRequest(req.WithContext(ctx))
			id, _ := c.Get(requestIDKey).(string) //nolint:errcheck // empty is fine
			log := logger.WithTrace(ctx, s.Logger.With().Str("request_id", id).Logger())
			c.Set(loggerKey, &log)

			if err := next(c); err != nil {
				c.Error(err) // writes the response now, so the status below is the real one
			}
			status, route := c.Response().Status, c.Path()
			if route == "" {
				route = "unmatched"
			}
			took := time.Since(start)
			span.SetAttributes(attribute.Int("http.response.status_code", status), attribute.String("http.route", route))
			s.Metrics.HTTPRequests.WithLabelValues(route, req.Method, strconv.Itoa(status)).Inc()
			s.Metrics.HTTPDuration.WithLabelValues(route).Observe(took.Seconds())
			// The route pattern is logged, not the URL, which could carry personal data.
			ev := Logger(c).Info()
			if status >= http.StatusInternalServerError {
				ev = Logger(c).Error()
			}
			ev.Str("method", req.Method).Str("route", route).Int("status", status).Dur("latency", took).Msg("request")
			return nil
		}
	}
}

// Logger returns the request logger.
func Logger(c echo.Context) *zerolog.Logger {
	if l, ok := c.Get(loggerKey).(*zerolog.Logger); ok {
		return l
	}
	nop := zerolog.Nop()
	return &nop
}

// RequireAuth verifies the bearer token and stores the identity. The logger gets the tenant
// afterwards; the boilerplate built its logger before the user was known.
func RequireAuth(v auth.Verifier) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			token, ok := strings.CutPrefix(c.Request().Header.Get(echo.HeaderAuthorization), "Bearer ")
			if !ok || token == "" {
				return errs.NewUnauthorizedError("Unauthorized", false)
			}
			id, err := v.Verify(c.Request().Context(), token)
			if err != nil {
				Logger(c).Info().Msg("token rejected")
				return errs.NewUnauthorizedError("Unauthorized", false)
			}
			c.Set(identityKey, id)
			l := Logger(c).With().Str("tenant_id", id.TenantID).Str("user_id", id.UserID).Logger()
			c.Set(loggerKey, &l)
			return next(c)
		}
	}
}

// Identity returns the verified caller. It panics if RequireAuth did not run, which is a routing bug.
func Identity(c echo.Context) auth.Identity {
	return c.Get(identityKey).(auth.Identity) //nolint:errcheck,forcetypeassert // see above
}

// RateLimit limits each user of each tenant.
func RateLimit(l *ratelimit.Limiter, m *telemetry.Metrics) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			id := Identity(c)
			if !l.Allow(c.Request().Context(), id.TenantID+":"+id.UserID) {
				m.RateLimited.Inc()
				c.Response().Header().Set("Retry-After", "1")
				return errs.NewRateLimitedError()
			}
			return next(c)
		}
	}
}

// ErrorHandler turns every error into one JSON shape and never shows internal detail.
func ErrorHandler(err error, c echo.Context) {
	if c.Response().Committed {
		return
	}
	out := toHTTPError(err)
	if out.Status >= http.StatusInternalServerError {
		Logger(c).Error().Err(err).Msg("request failed")
	}
	if c.Request().Method == http.MethodHead {
		_ = c.NoContent(out.Status)
		return
	}
	_ = c.JSON(out.Status, out)
}

func toHTTPError(err error) *errs.HTTPError {
	var httpErr *errs.HTTPError
	if errors.As(err, &httpErr) {
		return httpErr
	}
	var echoErr *echo.HTTPError
	if errors.As(err, &echoErr) {
		text := http.StatusText(echoErr.Code)
		return &errs.HTTPError{Code: errs.MakeUpperCaseWithUnderscores(text), Message: text, Status: echoErr.Code}
	}
	var connErr *pgconn.ConnectError
	if errors.As(err, &connErr) || pgconn.Timeout(err) {
		return errs.NewUnavailableError("The service is temporarily unavailable")
	}
	if errors.As(sqlerr.HandleError(err), &httpErr) {
		return httpErr
	}
	return errs.NewInternalServerError()
}
