// Package telemetry sets up OpenTelemetry traces and Prometheus metrics.
package telemetry

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"time"

	"agent-sandboxing/backend/internal/config"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

// Tracer is used by every package.
func Tracer() trace.Tracer { return otel.Tracer("agent-sandboxing") }

// SetupTracing always creates trace IDs, and exports spans only when an endpoint is set.
func SetupTracing(ctx context.Context, cfg *config.Config, component string) (func(context.Context) error, error) {
	otel.SetTextMapPropagator(propagation.TraceContext{})
	opts := []sdktrace.TracerProviderOption{sdktrace.WithResource(resource.NewSchemaless(
		attribute.String("service.name", "agent-sandboxing"),
		attribute.String("service.component", component),
		attribute.String("deployment.environment.name", cfg.Primary.Env),
	))}
	if cfg.Otel.Endpoint != "" {
		exp, err := otlptracehttp.New(ctx, otlptracehttp.WithEndpointURL(cfg.Otel.Endpoint))
		if err != nil {
			return nil, fmt.Errorf("create trace exporter: %w", err)
		}
		opts = append(opts, sdktrace.WithBatcher(exp))
	}
	tp := sdktrace.NewTracerProvider(opts...)
	otel.SetTracerProvider(tp)
	return tp.Shutdown, nil
}

// TraceParent serialises the span in ctx so another process can continue it.
func TraceParent(ctx context.Context) string {
	c := propagation.MapCarrier{}
	propagation.TraceContext{}.Inject(ctx, c)
	return c["traceparent"]
}

// WithTraceParent continues a trace started elsewhere.
func WithTraceParent(ctx context.Context, tp string) context.Context {
	return propagation.TraceContext{}.Extract(ctx, propagation.MapCarrier{"traceparent": tp})
}

// Metrics holds every metric. No label carries a tenant, user or run ID.
type Metrics struct {
	Registry *prometheus.Registry
	// Ready is served as /ready on the metrics port, for roles without an API.
	Ready atomic.Bool

	HTTPRequests  *prometheus.CounterVec
	HTTPDuration  *prometheus.HistogramVec
	RateLimited   prometheus.Counter
	RateFallback  prometheus.Counter
	OutboxPending prometheus.Gauge
	OutboxOldest  prometheus.Gauge
	RelayErrors   prometheus.Counter
	WorkerErrors  *prometheus.CounterVec

	StartSeconds    *prometheus.HistogramVec
	Runs            *prometheus.CounterVec
	SandboxesLive   *prometheus.GaugeVec
	WarmReady       prometheus.Gauge
	Denials         *prometheus.CounterVec
	LimitHits       *prometheus.CounterVec
	DeadlineLateSec prometheus.Histogram
	TeardownSeconds prometheus.Histogram
	TeardownRetries *prometheus.CounterVec
	Orphans         prometheus.Counter
	Heartbeat       *prometheus.GaugeVec
}

// NewMetrics registers all metrics.
func NewMetrics() *Metrics {
	r := prometheus.NewRegistry()
	r.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	counter := func(name, help string, labels ...string) *prometheus.CounterVec {
		c := prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: "sandbox", Name: name, Help: help}, labels)
		r.MustRegister(c)
		return c
	}
	gauge := func(name, help string, labels ...string) *prometheus.GaugeVec {
		g := prometheus.NewGaugeVec(prometheus.GaugeOpts{Namespace: "sandbox", Name: name, Help: help}, labels)
		r.MustRegister(g)
		return g
	}
	histogram := func(name, help string, buckets []float64, labels ...string) *prometheus.HistogramVec {
		h := prometheus.NewHistogramVec(prometheus.HistogramOpts{Namespace: "sandbox", Name: name, Help: help, Buckets: buckets}, labels)
		r.MustRegister(h)
		return h
	}
	fast := []float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10}
	m := &Metrics{
		Registry:      r,
		HTTPRequests:  counter("http_requests_total", "HTTP requests.", "route", "method", "status"),
		HTTPDuration:  histogram("http_request_seconds", "HTTP latency.", fast, "route"),
		RateLimited:   counter("rate_limited_total", "Requests refused by the rate limit.").WithLabelValues(),
		RateFallback:  counter("rate_limit_fallback_total", "Rate limit checks made without Redis.").WithLabelValues(),
		OutboxPending: gauge("outbox_pending", "Outbox rows not yet published.").WithLabelValues(),
		OutboxOldest:  gauge("outbox_oldest_seconds", "Age of the oldest unpublished row.").WithLabelValues(),
		RelayErrors:   counter("relay_errors_total", "Failed publishes.").WithLabelValues(),
		WorkerErrors:  counter("worker_errors_total", "Failed background jobs.", "job"),

		StartSeconds:    histogram("start_seconds", "Claim to first command accepted.", fast, "driver", "mode"),
		Runs:            counter("runs_total", "Finished runs.", "state", "reason"),
		SandboxesLive:   gauge("sandboxes", "Sandboxes on this host.", "state"),
		WarmReady:       gauge("warm_pool_ready", "Clean sandboxes waiting.").WithLabelValues(),
		Denials:         counter("denials_total", "Requests the host refused. A denial is not a confirmed attack.", "source", "type"),
		LimitHits:       counter("limit_hits_total", "Limits reached, seen from the host.", "limit"),
		DeadlineLateSec: histogram("deadline_overrun_seconds", "How late a deadline was enforced.", fast).WithLabelValues().(prometheus.Histogram), //nolint:errcheck,forcetypeassert // always a Histogram
		TeardownSeconds: histogram("teardown_seconds", "Freeze to confirmed cleanup.", fast).WithLabelValues().(prometheus.Histogram),              //nolint:errcheck,forcetypeassert // always a Histogram
		TeardownRetries: counter("teardown_failures_total", "Teardown steps that failed and will be retried.", "step"),
		Orphans:         counter("orphans_removed_total", "Sandboxes removed by the reaper.").WithLabelValues(),
		Heartbeat:       gauge("heartbeat_timestamp_seconds", "Last loop of each component.", "component"),
	}
	// increase() does not see a series that first appears with the value 1, so the first failure would raise no alert.
	for _, step := range []string{"stop", "revoke", "export", "terminate", "wipe", "confirm", "release", "database", "reaper"} {
		m.TeardownRetries.WithLabelValues(step)
	}
	for _, reason := range []string{"host_shutdown", "input_unavailable", "network_not_detached", "network_unavailable", "unpack_failed"} {
		m.Runs.WithLabelValues("infra_error", reason)
	}
	return m
}

// ServeMetrics runs the metrics listener until ctx ends.
func ServeMetrics(ctx context.Context, addr string, m *Metrics) error {
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(m.Registry, promhttp.HandlerOpts{}))
	mux.HandleFunc("/ready", func(w http.ResponseWriter, _ *http.Request) {
		if !m.Ready.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	})
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		stop, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(stop)
	}()
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("metrics listener: %w", err)
	}
	return nil
}
