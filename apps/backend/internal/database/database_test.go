package database

import (
	"net/url"
	"testing"
	"time"

	"agent-sandboxing/backend/internal/config"

	"github.com/stretchr/testify/require"
)

// Boilerplate problem 2: these settings were read but never applied.
func TestPoolConfigAppliesEverySetting(t *testing.T) {
	pc, err := PoolConfig(config.DatabaseConfig{
		Host: "db", Port: 5432, User: "u", Password: "a b+/?#@", Name: "n", SSLMode: "disable",
		MaxOpenConns: 7, MinIdleConns: 3, ConnMaxLifetime: 11 * time.Minute, ConnMaxIdleTime: 2 * time.Minute,
	})
	require.NoError(t, err)
	require.EqualValues(t, 7, pc.MaxConns)
	require.EqualValues(t, 3, pc.MinIdleConns)
	require.Equal(t, 11*time.Minute, pc.MaxConnLifetime)
	require.Equal(t, 2*time.Minute, pc.MaxConnIdleTime)
	require.Equal(t, "a b+/?#@", pc.ConnConfig.Password, "problem 14: password must survive the URL")
}

func TestDSNIsAValidURL(t *testing.T) {
	_, err := url.Parse(DSN(config.DatabaseConfig{Host: "::1", Port: 1, User: "u", Password: "%zz", Name: "n"}))
	require.NoError(t, err)
}
