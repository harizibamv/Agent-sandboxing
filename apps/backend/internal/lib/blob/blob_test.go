package blob

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestDiskRoundTripLimitAndRetention(t *testing.T) {
	ctx := context.Background()
	d, err := NewDisk(t.TempDir())
	require.NoError(t, err)

	sum, n, err := d.Put(ctx, "input/01", strings.NewReader("hello"), 5)
	require.NoError(t, err)
	require.EqualValues(t, 5, n)
	require.Equal(t, "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824", sum)
	r, _, err := d.Open(ctx, "input/01")
	require.NoError(t, err)
	body, err := io.ReadAll(r)
	require.NoError(t, r.Close())
	require.NoError(t, err)
	require.Equal(t, "hello", string(body))

	_, _, err = d.Put(ctx, "input/02", strings.NewReader("123456"), 5)
	require.ErrorIs(t, err, ErrTooLarge)
	_, _, err = d.Open(ctx, "input/02")
	require.ErrorIs(t, err, ErrNotFound)

	for _, key := range []string{"../x", "input/../../x", "input/a/b", "/etc/passwd", ""} {
		_, _, err = d.Put(ctx, key, strings.NewReader("x"), 5)
		require.Error(t, err, key)
	}
	deleted, err := d.DeleteOlderThan(ctx, "input", time.Now().Add(time.Hour))
	require.NoError(t, err)
	require.Equal(t, 1, deleted)
}
