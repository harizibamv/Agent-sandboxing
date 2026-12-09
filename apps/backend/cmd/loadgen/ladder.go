package main

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"agent-sandboxing/backend/internal/auth"
	"agent-sandboxing/backend/internal/model"
	"agent-sandboxing/backend/internal/testing/client"

	"github.com/google/uuid"
)

const (
	ladderPoll   = 400 * time.Millisecond // slow on purpose: the observer must not become the load
	perTenant    = 20                     // the default quota of a tenant
	maxAgents    = tenants * perTenant
	settleFor    = 3 * time.Second
	resultFolder = 0o750
)

// latency holds milliseconds.
type latency struct {
	P50 int64 `json:"p50"`
	P95 int64 `json:"p95"`
	P99 int64 `json:"p99"`
	Max int64 `json:"max"`
}

// step is the result of one rung, and the content of its JSON file.
type step struct {
	Phase      string         `json:"phase"`
	Slots      int            `json:"slots"`
	Pool       int            `json:"warm_pool"`
	Agents     int            `json:"agents"`
	Began      time.Time      `json:"began"`
	Seconds    float64        `json:"seconds"`
	Runs       int            `json:"runs"`
	Failed     int            `json:"failed"`
	Reasons    map[string]int `json:"failure_reasons,omitempty"`
	WarmStarts int            `json:"warm_starts"`
	PerSecond  float64        `json:"runs_per_second"`
	Wait       latency        `json:"queue_wait_ms"`
	Start      latency        `json:"start_ms"`
	Total      latency        `json:"request_to_end_ms"`
}

// ladder runs the same steps for every phase. Each agent is a user who starts the next run when the last one has ended.
// All times come from the server's own records, not from this program's polling.
func (l *load) ladder(ctx context.Context, agents string, length time.Duration, s step, dir string) error {
	shared := &http.Transport{MaxIdleConnsPerHost: maxAgents, ResponseHeaderTimeout: 30 * time.Second}
	fmt.Println("agents  runs  failed  runs/s  warm   wait p50/p95      start p50/p95/p99    request to end p50/p95/p99 (ms)")
	for i, field := range strings.Split(agents, ",") {
		n, err := strconv.Atoi(field)
		if err != nil || n < 1 || n > maxAgents {
			return fmt.Errorf("agents must be 1 to %d: %q", maxAgents, field)
		}
		cs := make([]*client.Client, n)
		for a := range cs {
			// The rate limit counts users, so every agent is its own user.
			token, err := l.issue(auth.Identity{TenantID: l.tenants[a%tenants], UserID: "agent-" + strconv.Itoa(a)}, time.Hour)
			if err != nil {
				return err
			}
			cs[a] = client.New(l.clients[0].Base, token)
			cs[a].HTTP.Transport = shared
		}
		r := s
		r.Agents = n
		l.rung(ctx, cs, length, &r)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		fmt.Printf("%6d %5d %7d %7.2f %5d %6d/%-6d %6d/%d/%-8d %6d/%d/%d\n", n, r.Runs, r.Failed, r.PerSecond, r.WarmStarts,
			r.Wait.P50, r.Wait.P95, r.Start.P50, r.Start.P95, r.Start.P99, r.Total.P50, r.Total.P95, r.Total.P99)
		if r.Failed > 0 {
			fmt.Println("       failures:", r.Reasons)
		}
		if err := save(filepath.Join(dir, s.Phase, fmt.Sprintf("%02d_%dagents.json", i+1, n)), r); err != nil {
			return err
		}
		time.Sleep(settleFor)
	}
	return nil
}

func (l *load) rung(ctx context.Context, cs []*client.Client, length time.Duration, out *step) {
	var mu sync.Mutex
	var wg sync.WaitGroup
	var wait, start, total []time.Duration
	out.Reasons = map[string]int{}
	out.Began = time.Now().UTC()
	for a, c := range cs {
		wg.Go(func() {
			for time.Since(out.Began) < length && ctx.Err() == nil {
				r, err := follow(ctx, c, l.inputs[a%tenants])
				mu.Lock()
				out.Runs++
				switch {
				case err != nil:
					out.Failed++
					out.Reasons[err.Error()]++
				case r.State != model.RunSucceeded || r.ClaimedAt == nil || r.FinishedAt == nil || r.StartMS == nil || r.WarmStart == nil:
					out.Failed++
					out.Reasons[string(r.State)+" "+r.Reason]++
				default:
					wait = append(wait, r.ClaimedAt.Sub(r.CreatedAt))
					start = append(start, time.Duration(*r.StartMS)*time.Millisecond)
					total = append(total, r.FinishedAt.Sub(r.CreatedAt))
					if *r.WarmStart {
						out.WarmStarts++
					}
				}
				mu.Unlock()
				if err != nil {
					time.Sleep(time.Second) // an error must not turn into a flood of requests
				}
			}
		})
	}
	wg.Wait()
	out.Seconds = time.Since(out.Began).Seconds() // includes the time to finish the runs that were still waiting
	out.PerSecond = float64(out.Runs-out.Failed) / out.Seconds
	out.Wait, out.Start, out.Total = summary(wait), summary(start), summary(total)
}

func follow(ctx context.Context, c *client.Client, input uuid.UUID) (*model.Run, error) {
	ctx, cancel := context.WithTimeout(ctx, runWait)
	defer cancel()
	r, err := c.Create(ctx, "", client.Request{InputID: input, Profile: "node", EgressPolicy: "none", Test: client.Command{Argv: []string{"/bin/sh", "-c", "exit 0"}, TimeoutSeconds: 60}})
	t := time.NewTicker(ladderPoll)
	defer t.Stop()
	for err == nil && !r.State.Terminal() {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-t.C:
			r, err = c.Get(ctx, r.ID)
		}
	}
	return r, err
}

func summary(d []time.Duration) latency {
	if len(d) == 0 {
		return latency{}
	}
	slices.Sort(d)
	at := func(q float64) int64 { return d[min(len(d)-1, int(q*float64(len(d))))].Milliseconds() }
	return latency{at(.5), at(.95), at(.99), d[len(d)-1].Milliseconds()}
}

func save(path string, r step) error {
	r.Reasons = maps.Clone(r.Reasons)
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), resultFolder); err != nil { //nolint:gosec // the operator names the folder
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644) //nolint:gosec // results are public
}
