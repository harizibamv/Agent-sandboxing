// Package output carries guest output from the host to API clients.
//
// Redis holds the live copy and can be lost. The blob written at the end of the run is the final
// copy. Chunk numbers are the same in both, so a client can resume from either.
// Everything here is text produced by hostile code: it is never parsed or trusted (R8).
package output

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	liveTTL    = time.Hour
	maxChunks  = 5000
	readCount  = 100
	opTimeout  = 2 * time.Second
	maxLineLen = 1 << 20
)

// Chunk is one piece of output. N starts at 1.
type Chunk struct {
	N       int64  `json:"n"`
	Command string `json:"command"`
	Stream  string `json:"stream"`
	Data    string `json:"data"`
}

// Live is the Redis copy.
type Live struct{ rdb redis.UniversalClient }

func NewLive(rdb redis.UniversalClient) *Live { return &Live{rdb: rdb} }

func key(runID string) string { return "out:" + runID }

// Append adds one chunk.
func (l *Live) Append(ctx context.Context, runID string, c Chunk) error {
	return l.add(ctx, runID, c.N, map[string]any{"command": c.Command, "stream": c.Stream, "data": c.Data})
}

// End marks the output as complete. n must be one more than the last chunk.
func (l *Live) End(ctx context.Context, runID string, n int64) error {
	return l.add(ctx, runID, n, map[string]any{"end": "1"})
}

func (l *Live) add(ctx context.Context, runID string, n int64, values map[string]any) error {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	p := l.rdb.Pipeline()
	p.XAdd(ctx, &redis.XAddArgs{Stream: key(runID), ID: strconv.FormatInt(n, 10) + "-0", MaxLen: maxChunks, Approx: true, Values: values})
	p.Expire(ctx, key(runID), liveTTL)
	if _, err := p.Exec(ctx); err != nil {
		return fmt.Errorf("append output: %w", err)
	}
	return nil
}

// Read waits up to block for chunks after the given number. ended is true once the end marker is seen.
func (l *Live) Read(ctx context.Context, runID string, after int64, block time.Duration) (chunks []Chunk, ended bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, block+opTimeout)
	defer cancel()
	res, err := l.rdb.XRead(ctx, &redis.XReadArgs{
		Streams: []string{key(runID), strconv.FormatInt(after, 10) + "-0"}, Count: readCount, Block: block,
	}).Result()
	if errors.Is(err, redis.Nil) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("read output: %w", err)
	}
	for _, m := range res[0].Messages {
		if _, ok := m.Values["end"]; ok {
			return chunks, true, nil
		}
		num, _, _ := strings.Cut(m.ID, "-")
		n, err := strconv.ParseInt(num, 10, 64)
		if err != nil {
			return nil, false, fmt.Errorf("read output: %w", err)
		}
		str := func(k string) string { s, _ := m.Values[k].(string); return s } //nolint:errcheck // absent means empty
		chunks = append(chunks, Chunk{N: n, Command: str("command"), Stream: str("stream"), Data: str("data")})
	}
	return chunks, false, nil
}

// WriteLog writes the final copy, one JSON object per line.
func WriteLog(w io.Writer, c Chunk) error {
	raw, err := json.Marshal(c)
	if err != nil {
		return fmt.Errorf("encode chunk: %w", err)
	}
	_, err = w.Write(append(raw, '\n'))
	return err
}

// ReadLog calls fn for every chunk after the given number.
func ReadLog(r io.Reader, after int64, fn func(Chunk) error) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), maxLineLen)
	for sc.Scan() {
		var c Chunk
		if err := json.Unmarshal(sc.Bytes(), &c); err != nil {
			return fmt.Errorf("decode chunk: %w", err)
		}
		if c.N <= after {
			continue
		}
		if err := fn(c); err != nil {
			return err
		}
	}
	return sc.Err()
}
