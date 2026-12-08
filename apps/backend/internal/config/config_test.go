package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func environ(extra ...string) func() []string {
	base := []string{
		"SANDBOX_PRIMARY.ENV=local", "SANDBOX_DATABASE.HOST=db", "SANDBOX_DATABASE.USER=u", "SANDBOX_DATABASE.NAME=n",
		"SANDBOX_REDIS.ADDRESS=redis:6379", "SANDBOX_AUTH.PROVIDER=local",
		"SANDBOX_AUTH.LOCAL_SECRET=0123456789abcdef0123456789abcdef", "OTHER_VAR=ignored",
	}
	return func() []string { return append(base, extra...) }
}

func TestLoadAppliesDefaultsAndOverrides(t *testing.T) {
	cfg, err := load(environ("SANDBOX_DATABASE.CONN_MAX_LIFETIME=7m", "SANDBOX_HOST.SLOTS=9"))
	require.NoError(t, err)
	require.Equal(t, "7m0s", cfg.Database.ConnMaxLifetime.String())
	require.Equal(t, 9, cfg.Host.Slots)
	require.Equal(t, "gvisor", cfg.Host.Driver)
}

func TestLoadRefusesUnsafeSettings(t *testing.T) {
	for name, extra := range map[string]string{
		"redis URL instead of host:port": "SANDBOX_REDIS.ADDRESS=redis://localhost:6379",
		"local issuer in production":     "SANDBOX_PRIMARY.ENV=production",
		"short local secret":             "SANDBOX_AUTH.LOCAL_SECRET=short",
		"unknown driver":                 "SANDBOX_HOST.DRIVER=docker",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := load(environ(extra))
			require.Error(t, err)
		})
	}
}

func TestR7_DevelopmentDriverRefusedInProduction(t *testing.T) {
	_, err := load(environ("SANDBOX_PRIMARY.ENV=production", "SANDBOX_AUTH.PROVIDER=clerk",
		"SANDBOX_AUTH.CLERK_SECRET=x", "SANDBOX_HOST.DRIVER=runc-dev"))
	require.ErrorContains(t, err, "runc-dev is refused in production")
}
