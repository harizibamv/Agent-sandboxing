// Package ratelimit limits requests per tenant and user across all API processes.
package ratelimit

import (
	"context"
	"sync"
	"time"

	"agent-sandboxing/backend/internal/lib/clock"

	"github.com/redis/go-redis/v9"
	"golang.org/x/time/rate"
)

const (
	redisTimeout = 200 * time.Millisecond
	// When Redis is down each process allows a quarter of the normal rate: stricter, but not closed.
	fallbackDivisor = 4
	maxLocalKeys    = 10_000
)

// tokenBucket is atomic in Redis and takes its time from the Redis server.
var tokenBucket = redis.NewScript(`
local t = redis.call('TIME')
local now = tonumber(t[1]) + tonumber(t[2]) / 1000000
local rate, burst = tonumber(ARGV[1]), tonumber(ARGV[2])
local b = redis.call('HMGET', KEYS[1], 'n', 't')
local n = math.min(burst, (tonumber(b[1]) or burst) + math.max(0, now - (tonumber(b[2]) or now)) * rate)
local ok = 0
if n >= 1 then n = n - 1; ok = 1 end
redis.call('HSET', KEYS[1], 'n', tostring(n), 't', tostring(now))
redis.call('EXPIRE', KEYS[1], math.ceil(burst / rate) + 1)
return ok`)

// Limiter is a token bucket in Redis with a local fallback.
type Limiter struct {
	rdb        redis.UniversalClient
	perSecond  int
	burst      int
	onFallback func(error)
	clk        clock.Clock

	mu    sync.Mutex
	local map[string]*rate.Limiter
}

func New(rdb redis.UniversalClient, perSecond, burst int, clk clock.Clock, onFallback func(error)) *Limiter {
	return &Limiter{
		rdb: rdb, perSecond: perSecond, burst: burst, onFallback: onFallback, clk: clk,
		local: map[string]*rate.Limiter{},
	}
}

// Allow takes one token for key.
func (l *Limiter) Allow(ctx context.Context, key string) bool {
	rctx, cancel := context.WithTimeout(ctx, redisTimeout)
	defer cancel()
	ok, err := tokenBucket.Run(rctx, l.rdb, []string{"rl:" + key}, l.perSecond, l.burst).Int()
	if err == nil {
		return ok == 1
	}
	l.onFallback(err)
	return l.allowLocal(key)
}

func (l *Limiter) allowLocal(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	lim, ok := l.local[key]
	if !ok {
		if len(l.local) >= maxLocalKeys {
			clear(l.local)
		}
		lim = rate.NewLimiter(rate.Limit(float64(l.perSecond)/fallbackDivisor), max(1, l.burst/fallbackDivisor))
		l.local[key] = lim
	}
	return lim.AllowN(l.clk.Now(), 1)
}
