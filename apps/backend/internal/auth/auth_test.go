package auth

import (
	"context"
	"testing"
	"time"

	"agent-sandboxing/backend/internal/config"
	"agent-sandboxing/backend/internal/lib/clock"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

func local(t *testing.T) (*Local, *clock.Fake) {
	t.Helper()
	clk := clock.NewFake(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC))
	l, err := NewLocal(&config.Config{Auth: config.AuthConfig{LocalSecret: "0123456789abcdef0123456789abcdef"}}, clk)
	require.NoError(t, err)
	return l, clk
}

func TestLocalTokenRoundTripAndExpiry(t *testing.T) {
	l, clk := local(t)
	tok, err := l.Issue(Identity{TenantID: "t1", UserID: "u1"}, time.Minute)
	require.NoError(t, err)
	id, err := l.Verify(context.Background(), tok)
	require.NoError(t, err)
	require.Equal(t, Identity{TenantID: "t1", UserID: "u1"}, id)
	clk.Advance(2 * time.Minute)
	_, err = l.Verify(context.Background(), tok)
	require.ErrorIs(t, err, ErrInvalidToken)
}

func TestLocalRejectsForgedTokens(t *testing.T) {
	l, clk := local(t)
	claims := localClaims{TenantID: "t1", RegisteredClaims: jwt.RegisteredClaims{
		Issuer: localIssuer, Audience: jwt.ClaimStrings{localAudience}, Subject: "u",
		ExpiresAt: jwt.NewNumericDate(clk.Now().Add(time.Hour)),
	}}
	none, err := jwt.NewWithClaims(jwt.SigningMethodNone, claims).SignedString(jwt.UnsafeAllowNoneSignatureType)
	require.NoError(t, err)
	other, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte("another secret"))
	require.NoError(t, err)
	claims.TenantID = "../x"
	badTenant, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(l.secret)
	require.NoError(t, err)
	for _, tok := range []string{"", "x", none, other, badTenant} {
		_, err := l.Verify(context.Background(), tok)
		require.ErrorIs(t, err, ErrInvalidToken)
	}
}

func TestLocalIssuerRefusesProduction(t *testing.T) {
	_, err := NewLocal(&config.Config{Primary: config.Primary{Env: "production"}}, clock.Real{})
	require.Error(t, err)
}
