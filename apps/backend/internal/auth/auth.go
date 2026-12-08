// Package auth turns a bearer token into a verified identity.
package auth

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"time"

	"agent-sandboxing/backend/internal/config"
	"agent-sandboxing/backend/internal/lib/clock"

	"github.com/clerk/clerk-sdk-go/v2"
	"github.com/clerk/clerk-sdk-go/v2/jwks"
	clerkjwt "github.com/clerk/clerk-sdk-go/v2/jwt"
	"github.com/golang-jwt/jwt/v5"
)

// ErrInvalidToken is returned for every rejected token, without saying why.
var ErrInvalidToken = errors.New("invalid token")

const (
	localIssuer   = "sandbox-local"
	localAudience = "sandbox-api"
	maxTokenLen   = 8 << 10
	leeway        = 5 * time.Second
	verifyTimeout = 5 * time.Second
)

var idRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// Identity is who is calling. It comes from the token and from nowhere else.
type Identity struct {
	TenantID string
	UserID   string
}

// Verifier checks a token.
type Verifier interface {
	Verify(ctx context.Context, token string) (Identity, error)
}

// New picks the provider. config refuses "local" in production, and so does NewLocal.
func New(cfg *config.Config, clk clock.Clock) (Verifier, error) {
	if cfg.Auth.Provider == "local" {
		return NewLocal(cfg, clk)
	}
	return newClerk(cfg.Auth.ClerkSecret), nil
}

// Local signs and verifies tokens for development and tests.
type Local struct {
	secret []byte
	clk    clock.Clock
}

// NewLocal refuses to run in production.
func NewLocal(cfg *config.Config, clk clock.Clock) (*Local, error) {
	if cfg.Primary.Env == config.EnvProduction {
		return nil, errors.New("the local token issuer is refused in production")
	}
	return &Local{secret: []byte(cfg.Auth.LocalSecret), clk: clk}, nil
}

type localClaims struct {
	jwt.RegisteredClaims
	TenantID string `json:"tenant_id"`
}

// Issue signs a token.
func (l *Local) Issue(id Identity, ttl time.Duration) (string, error) {
	if !idRe.MatchString(id.TenantID) || !idRe.MatchString(id.UserID) {
		return "", errors.New("tenant and user must be 1 to 128 letters, digits, - or _")
	}
	now := l.clk.Now()
	return jwt.NewWithClaims(jwt.SigningMethodHS256, localClaims{
		TenantID: id.TenantID,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer: localIssuer, Audience: jwt.ClaimStrings{localAudience}, Subject: id.UserID,
			IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
		},
	}).SignedString(l.secret)
}

func (l *Local) Verify(_ context.Context, token string) (Identity, error) {
	if len(token) > maxTokenLen {
		return Identity{}, ErrInvalidToken
	}
	var c localClaims
	_, err := jwt.ParseWithClaims(token, &c, func(*jwt.Token) (any, error) { return l.secret, nil },
		jwt.WithValidMethods([]string{"HS256"}), jwt.WithIssuer(localIssuer), jwt.WithAudience(localAudience),
		jwt.WithExpirationRequired(), jwt.WithLeeway(leeway), jwt.WithTimeFunc(l.clk.Now))
	if err != nil {
		return Identity{}, fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}
	return checked(c.TenantID, c.Subject)
}

type clerkVerifier struct{ keys *jwks.Client }

func newClerk(secret string) *clerkVerifier {
	return &clerkVerifier{keys: jwks.NewClient(&clerk.ClientConfig{BackendConfig: clerk.BackendConfig{Key: clerk.String(secret)}})}
}

// Verify uses the active Clerk organisation as the tenant.
func (v *clerkVerifier) Verify(ctx context.Context, token string) (Identity, error) {
	if len(token) > maxTokenLen {
		return Identity{}, ErrInvalidToken
	}
	ctx, cancel := context.WithTimeout(ctx, verifyTimeout)
	defer cancel()
	claims, err := clerkjwt.Verify(ctx, &clerkjwt.VerifyParams{Token: token, JWKSClient: v.keys, Leeway: leeway})
	if err != nil {
		return Identity{}, fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}
	return checked(claims.ActiveOrganizationID, claims.Subject)
}

func checked(tenant, user string) (Identity, error) {
	if !idRe.MatchString(tenant) || !idRe.MatchString(user) {
		return Identity{}, ErrInvalidToken
	}
	return Identity{TenantID: tenant, UserID: user}, nil
}
