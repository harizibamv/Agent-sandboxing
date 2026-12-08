// Package rpc is the narrow channel between the host service and the guest agent.
//
// Frames are a 4-byte length and strict JSON over the agent's inherited stdin and stdout. The guest
// may be fully hostile, so the host treats every frame as untrusted input.
package rpc

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
)

const (
	// MaxFrame is the largest frame body.
	MaxFrame = 64 << 10
	// MaxData is the largest piece of output in one frame, before base64.
	MaxData = 32 << 10
	// KeySize is the session key length. The host writes the key before the first frame.
	KeySize = 32

	headerSize = 4
)

// Type names a message.
type Type string

const (
	RunCmd    Type = "run_cmd"
	Configure Type = "configure"
	Status    Type = "status"
	Stop      Type = "stop"

	Hello       Type = "hello"
	Started     Type = "started"
	Output      Type = "output"
	Exited      Type = "exited"
	StatusReply Type = "status_reply"
)

// Messages from host to guest.
type (
	RunCmdBody struct {
		ID   int      `json:"id"`
		Argv []string `json:"argv"`
		Env  []string `json:"env"`
	}
	// ConfigureBody arrives after the sandbox is bound. The key is a capability, not a credential.
	ConfigureBody struct {
		Gateway string `json:"gateway"`
		Key     []byte `json:"key"`
	}
	StopBody struct {
		ID int `json:"id"`
	}
	Empty struct{}
)

// Messages from guest to host. Everything in them is a claim.
type (
	HelloBody struct {
		Version int `json:"version"`
	}
	StartedBody struct {
		ID int `json:"id"`
	}
	OutputBody struct {
		ID     int    `json:"id"`
		Stream string `json:"stream"`
		Data   []byte `json:"data"`
	}
	ExitedBody struct {
		ID    int    `json:"id"`
		Code  int    `json:"code"`
		Error string `json:"error,omitempty"`
	}
	StatusReplyBody struct {
		Configured bool `json:"configured"`
	}
)

// Version is checked in the hello message.
const Version = 1

var (
	// ErrBadFrame is a frame that was read in full but is not acceptable. The stream is still in step.
	ErrBadFrame = errors.New("bad frame")
	// ErrDesync means the stream cannot be used any more.
	ErrDesync = errors.New("channel lost")
)

// Frame is one checked message.
type Frame struct {
	Type Type
	Body json.RawMessage
}

type wire struct {
	Seq  uint64          `json:"seq"`
	Type Type            `json:"type"`
	Body json.RawMessage `json:"body"`
	MAC  []byte          `json:"mac"`
}

// Conn is one end of the channel.
type Conn struct {
	r       io.Reader
	key     []byte
	recvDir byte
	recvSeq uint64
	accept  map[Type]bool

	mu      sync.Mutex
	w       io.Writer
	sendDir byte
	sendSeq uint64
}

const (
	dirHostToGuest byte = 'h'
	dirGuestToHost byte = 'g'
)

// NewHost returns the host end.
func NewHost(r io.Reader, w io.Writer, key []byte) *Conn {
	return &Conn{r: r, w: w, key: key, sendDir: dirHostToGuest, recvDir: dirGuestToHost,
		accept: map[Type]bool{Hello: true, Started: true, Output: true, Exited: true, StatusReply: true}}
}

// NewGuest returns the guest end.
func NewGuest(r io.Reader, w io.Writer, key []byte) *Conn {
	return &Conn{r: r, w: w, key: key, sendDir: dirGuestToHost, recvDir: dirHostToGuest,
		accept: map[Type]bool{RunCmd: true, Configure: true, Status: true, Stop: true}}
}

func mac(key []byte, dir byte, seq uint64, t Type, body []byte) []byte {
	h := hmac.New(sha256.New, key)
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], seq)
	h.Write([]byte{dir})
	h.Write(n[:])
	h.Write([]byte(t))
	h.Write([]byte{0})
	h.Write(body)
	return h.Sum(nil)
}

// Send writes one message. It is safe for concurrent use.
func (c *Conn) Send(t Type, body any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("encode %s: %w", t, err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sendSeq++
	frame, err := json.Marshal(wire{Seq: c.sendSeq, Type: t, Body: raw, MAC: mac(c.key, c.sendDir, c.sendSeq, t, raw)})
	if err != nil {
		return fmt.Errorf("encode %s: %w", t, err)
	}
	if len(frame) > MaxFrame {
		c.sendSeq--
		return fmt.Errorf("%s message is too large", t)
	}
	buf := binary.BigEndian.AppendUint32(make([]byte, 0, headerSize+len(frame)), uint32(len(frame))) //nolint:gosec // checked above
	if _, err := c.w.Write(append(buf, frame...)); err != nil {
		return fmt.Errorf("send %s: %w", t, err)
	}
	return nil
}

// Recv reads one message. Only one goroutine may call it.
func (c *Conn) Recv() (Frame, error) {
	var head [headerSize]byte
	if _, err := io.ReadFull(c.r, head[:]); err != nil {
		return Frame{}, fmt.Errorf("%w: %w", ErrDesync, err)
	}
	n := binary.BigEndian.Uint32(head[:])
	if n == 0 || n > MaxFrame {
		return Frame{}, fmt.Errorf("%w: frame of %d bytes", ErrDesync, n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(c.r, buf); err != nil {
		return Frame{}, fmt.Errorf("%w: %w", ErrDesync, err)
	}
	var w wire
	if err := strict(buf, &w); err != nil {
		return Frame{}, fmt.Errorf("%w: %w", ErrBadFrame, err)
	}
	if !hmac.Equal(w.MAC, mac(c.key, c.recvDir, w.Seq, w.Type, w.Body)) {
		return Frame{}, fmt.Errorf("%w: wrong authentication code", ErrBadFrame)
	}
	if w.Seq != c.recvSeq+1 {
		return Frame{}, fmt.Errorf("%w: sequence %d after %d", ErrBadFrame, w.Seq, c.recvSeq)
	}
	c.recvSeq = w.Seq
	if !c.accept[w.Type] {
		return Frame{}, fmt.Errorf("%w: unexpected type", ErrBadFrame)
	}
	return Frame{Type: w.Type, Body: w.Body}, nil
}

// Decode parses a frame body and rejects unknown fields.
func Decode[T any](f Frame) (T, error) {
	var v T
	if err := strict(f.Body, &v); err != nil {
		return v, fmt.Errorf("%w: %w", ErrBadFrame, err)
	}
	return v, nil
}

func strict(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("data after the message")
	}
	return nil
}
