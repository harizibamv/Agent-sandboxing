package telemetry

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/require"
)

// The alerts use increase(), which misses the first failure of a series that did not exist before.
func TestFailureCountersExistBeforeTheFirstFailure(t *testing.T) {
	m := NewMetrics()
	require.Equal(t, 9, testutil.CollectAndCount(m.TeardownRetries))
	require.Equal(t, 5, testutil.CollectAndCount(m.Runs))
}
