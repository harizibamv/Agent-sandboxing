// Command loadgen measures the running stack. deploy/load.sh starts the stack with the right settings for each mode.
//
//	loadgen start  -n 60 -c 1        start times, from the host's clock
//	loadgen hold   -n 32 -seconds 15 that many sandboxes at the same time
//	loadgen rate   -rate 1 -for 10m  a steady rate of new runs
//	loadgen ladder -agents 5,10,25   more agents step by step; saves one JSON file per step
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"agent-sandboxing/backend/internal/auth"
	"agent-sandboxing/backend/internal/config"
	"agent-sandboxing/backend/internal/lib/clock"
	"agent-sandboxing/backend/internal/model"
	"agent-sandboxing/backend/internal/testing/client"

	"github.com/google/uuid"
)

// Each tenant may hold 20 runs, so the load is spread over several.
const (
	tenants = 16
	runWait = 3 * time.Minute
)

type sample struct {
	start, total time.Duration
	warm         bool
	err          error
}

type load struct {
	clients []*client.Client
	tenants []string
	issue   func(auth.Identity, time.Duration) (string, error)
	inputs  []uuid.UUID
	next    atomic.Int64
	mu      sync.Mutex
	samples []sample
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:])
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, "loadgen:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: loadgen start|hold|rate|ladder [flags]")
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	api := fs.String("api", "http://127.0.0.1:18700", "API address")
	secret := fs.String("secret", "local-development-secret-0123456789abcdef", "secret of the local issuer")
	n, c := fs.Int("n", 60, "runs"), fs.Int("c", 1, "at the same time")
	secs := fs.Int("seconds", 15, "how long each sandbox stays (hold)")
	gap := fs.Duration("gap", 0, "pause between runs, so that the pool can refill (start)")
	rate, length := fs.Float64("rate", 1, "runs per second (rate)"), fs.Duration("for", 10*time.Minute, "duration (rate)")
	agents := fs.String("agents", "5,10,25,50,100,200", "agents of each step (ladder)")
	st := step{}
	fs.StringVar(&st.Phase, "phase", "test", "name of the result folder (ladder)")
	fs.IntVar(&st.Slots, "slots", 0, "slots of the host, for the record (ladder)")
	fs.IntVar(&st.Pool, "pool", 0, "warm pool of the host, for the record (ladder)")
	dir := fs.String("out", "benchmark/results", "result folder (ladder)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	l, err := newLoad(ctx, *api, *secret)
	if err != nil {
		return err
	}
	began := time.Now()
	switch args[0] {
	case "start":
		var wg sync.WaitGroup
		var left atomic.Int64
		left.Store(int64(*n))
		for range *c {
			wg.Go(func() {
				for left.Add(-1) >= 0 && ctx.Err() == nil {
					l.one(ctx, 0)
					time.Sleep(*gap)
				}
			})
		}
		wg.Wait()
	case "hold":
		return l.hold(ctx, *n, *secs)
	case "ladder":
		return l.ladder(ctx, *agents, *length, st, *dir)
	case "rate":
		l.steady(ctx, *rate, *length)
	default:
		return errors.New("unknown mode")
	}
	return l.report(time.Since(began))
}

func newLoad(ctx context.Context, api, secret string) (*load, error) {
	v, err := auth.NewLocal(&config.Config{Primary: config.Primary{Env: "local"}, Auth: config.AuthConfig{LocalSecret: secret}}, clock.Real{})
	if err != nil {
		return nil, err
	}
	archive, err := client.Archive(client.File{Name: "a.txt", Body: []byte("x")})
	if err != nil {
		return nil, err
	}
	l := &load{issue: v.Issue}
	batch := uuid.NewString()[:8]
	for i := range tenants {
		tenant := "load-" + batch + "-" + strconv.Itoa(i)
		token, err := v.Issue(auth.Identity{TenantID: tenant, UserID: "load"}, time.Hour)
		if err != nil {
			return nil, err
		}
		cl := client.New(api, token)
		in, err := cl.Upload(ctx, archive)
		if err != nil {
			return nil, err
		}
		l.clients, l.inputs, l.tenants = append(l.clients, cl), append(l.inputs, in), append(l.tenants, tenant)
	}
	return l, nil
}

func (l *load) create(ctx context.Context, seconds int) (*client.Client, uuid.UUID, error) {
	i := int(l.next.Add(1)) % tenants
	r, err := l.clients[i].Create(ctx, "", client.Request{InputID: l.inputs[i], Profile: "node", EgressPolicy: "none",
		Test: client.Command{Argv: []string{"/bin/sh", "-c", "sleep " + strconv.Itoa(seconds)}, TimeoutSeconds: seconds + 60}})
	if err != nil {
		return nil, uuid.Nil, err
	}
	return l.clients[i], r.ID, nil
}

func (l *load) one(ctx context.Context, seconds int) {
	ctx, cancel := context.WithTimeout(ctx, runWait)
	defer cancel()
	began := time.Now()
	s := sample{}
	c, id, err := l.create(ctx, seconds)
	if err == nil {
		var r *model.Run
		r, err = c.Wait(ctx, id, client.Finished)
		switch {
		case err != nil:
		case r.State != model.RunSucceeded:
			err = fmt.Errorf("%s: %s", r.State, r.Reason)
		case r.StartMS != nil && r.WarmStart != nil:
			s.start, s.warm = time.Duration(*r.StartMS)*time.Millisecond, *r.WarmStart
		}
	}
	s.total, s.err = time.Since(began), err
	l.mu.Lock()
	l.samples = append(l.samples, s)
	l.mu.Unlock()
}

// steady opens runs on a fixed schedule, whether or not earlier ones have ended.
func (l *load) steady(ctx context.Context, rate float64, length time.Duration) {
	t := time.NewTicker(time.Duration(float64(time.Second) / rate))
	defer t.Stop()
	end := time.After(length)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		select {
		case <-ctx.Done():
			return
		case <-end:
			return
		case <-t.C:
			wg.Go(func() { l.one(ctx, 0) })
		}
	}
}

// hold starts n sandboxes and counts how many run at the same moment.
func (l *load) hold(ctx context.Context, n, seconds int) error {
	ctx, cancel := context.WithTimeout(ctx, runWait)
	defer cancel()
	type job struct {
		c  *client.Client
		id uuid.UUID
	}
	jobs := make([]job, n)
	for i := range jobs {
		c, id, err := l.create(ctx, seconds)
		if err != nil {
			return err
		}
		jobs[i] = job{c, id}
	}
	type span struct{ from, to time.Time }
	var spans []span
	reasons := map[string]int{}
	for _, j := range jobs {
		r, err := j.c.Wait(ctx, j.id, client.Finished)
		if err != nil {
			return err
		}
		reasons[string(r.State)+" "+r.Reason]++
		if cmd := r.Commands[0]; cmd.StartedAt != nil && cmd.FinishedAt != nil {
			spans = append(spans, span{*cmd.StartedAt, *cmd.FinishedAt})
		}
	}
	peak := 0
	for _, a := range spans {
		at := 0
		for _, b := range spans {
			if !b.from.After(a.from) && b.to.After(a.from) {
				at++
			}
		}
		peak = max(peak, at)
	}
	fmt.Printf("requested %d, running at the same time %d, results %v\n", n, peak, reasons)
	return nil
}

func quantiles(d []time.Duration) string {
	if len(d) == 0 {
		return "none"
	}
	slices.Sort(d)
	at := func(q float64) int64 { return d[min(len(d)-1, int(q*float64(len(d))))].Milliseconds() }
	return fmt.Sprintf("n=%d p50=%d p95=%d p99=%d max=%d ms", len(d), at(.5), at(.95), at(.99), d[len(d)-1].Milliseconds())
}

func (l *load) report(took time.Duration) error {
	var cold, warm, total []time.Duration
	failures := map[string]int{}
	for _, s := range l.samples {
		if s.err != nil {
			failures[s.err.Error()]++
			continue
		}
		total = append(total, s.total)
		if s.warm {
			warm = append(warm, s.start)
		} else {
			cold = append(cold, s.start)
		}
	}
	fmt.Printf("runs %d in %.0f s (%.2f per second), failed %d\n", len(l.samples), took.Seconds(), float64(len(l.samples))/took.Seconds(), len(l.samples)-len(total))
	fmt.Println("start, cold:   ", quantiles(cold))
	fmt.Println("start, warm:   ", quantiles(warm))
	fmt.Println("request to end:", quantiles(total))
	var lines []string
	for e, n := range failures {
		lines = append(lines, fmt.Sprintf("  %d x %s", n, e))
	}
	sort.Strings(lines)
	if len(lines) > 0 {
		return errors.New("failures:\n" + strings.Join(lines, "\n"))
	}
	return nil
}
