package proxy

import (
	"crypto/hmac"
	"net/http"
	"strconv"
	"sync"

	"agent-sandboxing/backend/internal/capability"
)

const seqWindow = 1024

// replayGuard accepts each number once. Requests may arrive out of order, so it keeps a window.
type replayGuard struct {
	mu   sync.Mutex
	high uint64
	seen map[uint64]struct{}
}

func (g *replayGuard) accept(seq uint64) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if seq == 0 || seq+seqWindow <= g.high {
		return false
	}
	if _, dup := g.seen[seq]; dup {
		return false
	}
	if g.seen == nil {
		g.seen = map[uint64]struct{}{}
	}
	g.seen[seq] = struct{}{}
	if seq > g.high {
		g.high = seq
		for s := range g.seen {
			if s+seqWindow <= g.high {
				delete(g.seen, s)
			}
		}
	}
	return true
}

// verify checks signature first, so that a forged request cannot use up sequence numbers.
func verify(key []byte, g *replayGuard, r *http.Request, uri string) (reason string) {
	seq, err := strconv.ParseUint(r.Header.Get(capability.HeaderSeq), 10, 63)
	if err != nil || r.Header.Get(capability.HeaderSignature) == "" {
		return "signature_missing"
	}
	if !hmac.Equal([]byte(r.Header.Get(capability.HeaderSignature)), []byte(capability.Sign(key, r.Method, r.Host, uri, seq))) {
		return "signature_invalid"
	}
	if !g.accept(seq) {
		return "replayed"
	}
	return ""
}
