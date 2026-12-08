package hostd

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"time"

	"agent-sandboxing/backend/internal/gate"
	"agent-sandboxing/backend/internal/lib/output"

	"github.com/rs/zerolog"
)

const (
	maxOutput  = 1 << 20
	maxLogBlob = 16 << 20 // JSON escaping can make the log larger than the output
	maxChunks  = 4000
	flushSize  = 32 << 10
	flushEvery = 100 * time.Millisecond
)

// recorder joins small pieces of output, limits the total, removes known secret shapes and sends the result to Redis
// and to the final log. Beyond the limit it discards, so a guest cannot fill the host's memory or disk.
type recorder struct {
	live *output.Live
	id   string
	log  *zerolog.Logger

	mu        sync.Mutex
	command   string
	stream    string
	buf       []byte
	total     int
	n         int64
	truncated bool
	closed    bool
	liveDown  bool
	final     bytes.Buffer
	stop      chan struct{}
	done      sync.WaitGroup
}

func newRecorder(live *output.Live, id string, log *zerolog.Logger) *recorder {
	r := &recorder{live: live, id: id, log: log, stop: make(chan struct{})}
	r.done.Go(func() {
		t := time.NewTicker(flushEvery)
		defer t.Stop()
		for {
			select {
			case <-r.stop:
				return
			case <-t.C:
				r.mu.Lock()
				r.flush()
				r.mu.Unlock()
			}
		}
	})
	return r
}

func (r *recorder) write(command, stream string, data []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.truncated {
		return
	}
	if r.command != command || r.stream != stream {
		r.flush()
		r.command, r.stream = command, stream
	}
	if room := maxOutput - r.total; len(data) > room || r.n >= maxChunks {
		data = data[:min(len(data), room)]
		r.truncated = true
	}
	r.total += len(data)
	r.buf = append(r.buf, data...)
	if len(r.buf) >= flushSize || r.truncated {
		r.flush()
	}
	if r.truncated {
		r.emit("system", "\n[output limit reached; the rest was discarded]\n")
	}
}

// flush must be called with mu held.
func (r *recorder) flush() {
	if len(r.buf) == 0 {
		return
	}
	text := string(gate.Redact(r.buf))
	r.buf = r.buf[:0]
	r.emit(r.stream, strings.ToValidUTF8(text, "\uFFFD"))
}

func (r *recorder) emit(stream, text string) {
	r.n++
	c := output.Chunk{N: r.n, Command: r.command, Stream: stream, Data: text}
	_ = output.WriteLog(&r.final, c)
	if r.liveDown {
		return // the final log still has everything
	}
	if err := r.live.Append(context.Background(), r.id, c); err != nil {
		r.liveDown = true
		r.log.Warn().Err(err).Msg("live output is off for this run")
	}
}

func (r *recorder) close() {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.flush()
	r.closed = true
	if !r.liveDown {
		_ = r.live.End(context.Background(), r.id, r.n+1)
	}
	r.mu.Unlock()
	close(r.stop)
	r.done.Wait()
}
