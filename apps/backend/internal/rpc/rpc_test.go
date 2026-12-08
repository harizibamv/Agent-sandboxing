package rpc

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var key = bytes.Repeat([]byte{7}, KeySize)

func TestRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	require.NoError(t, NewGuest(nil, &buf, key).Send(Output, OutputBody{ID: 1, Stream: "stdout", Data: make([]byte, MaxData)}))
	f, err := NewHost(&buf, nil, key).Recv()
	require.NoError(t, err)
	body, err := Decode[OutputBody](f)
	require.NoError(t, err)
	require.Len(t, body.Data, MaxData)
}

func TestR8_HostRejectsForgedReplayedAndForeignFrames(t *testing.T) {
	frame := func(k []byte, typ Type) []byte {
		var b bytes.Buffer
		require.NoError(t, NewGuest(nil, &b, k).Send(typ, Empty{}))
		return b.Bytes()
	}
	good := frame(key, Hello)

	_, err := NewHost(bytes.NewReader(frame(bytes.Repeat([]byte{8}, KeySize), Hello)), nil, key).Recv()
	require.ErrorIs(t, err, ErrBadFrame, "another sandbox's key")

	h := NewHost(bytes.NewReader(append(append([]byte{}, good...), good...)), nil, key)
	_, err = h.Recv()
	require.NoError(t, err)
	_, err = h.Recv()
	require.ErrorIs(t, err, ErrBadFrame, "replay")

	_, err = NewHost(bytes.NewReader(frame(key, RunCmd)), nil, key).Recv()
	require.ErrorIs(t, err, ErrBadFrame, "a guest may not send host messages")

	var reflected bytes.Buffer
	require.NoError(t, NewHost(nil, &reflected, key).Send(Hello, Empty{}))
	_, err = NewHost(&reflected, nil, key).Recv()
	require.ErrorIs(t, err, ErrBadFrame, "reflected from the host")
}

func TestR5_FrameSizeIsLimitedBeforeReading(t *testing.T) {
	head := binary.BigEndian.AppendUint32(nil, 1<<31)
	_, err := NewHost(bytes.NewReader(head), nil, key).Recv()
	require.ErrorIs(t, err, ErrDesync)
	require.Error(t, NewGuest(nil, &bytes.Buffer{}, key).Send(Exited, ExitedBody{Error: strings.Repeat("x", MaxFrame)}))
}

func FuzzHostRecv(f *testing.F) {
	var b bytes.Buffer
	_ = NewGuest(nil, &b, key).Send(Hello, HelloBody{Version: 1})
	f.Add(b.Bytes())
	f.Add([]byte{0, 0, 0, 2, '{', '}'})
	f.Fuzz(func(_ *testing.T, raw []byte) {
		h := NewHost(bytes.NewReader(raw), nil, key)
		for range 5 {
			if _, err := h.Recv(); err != nil {
				return
			}
		}
	})
}
