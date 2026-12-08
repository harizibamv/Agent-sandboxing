// Package capability signs requests from a sandbox to its proxy. The key is not a credential: it works only
// through one sandbox's own link and only until the run's deadline.
package capability

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
)

const (
	// HeaderSeq and HeaderSignature carry the proof. The proxy removes both.
	HeaderSeq       = "X-Sandbox-Seq"
	HeaderSignature = "X-Sandbox-Signature"
)

// Sign computes the proof for one request.
func Sign(key []byte, method, host, uri string, seq uint64) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(strings.Join([]string{method, host, uri, strconv.FormatUint(seq, 10)}, "\n")))
	return hex.EncodeToString(m.Sum(nil))
}
