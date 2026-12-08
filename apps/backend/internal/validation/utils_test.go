package validation

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"agent-sandboxing/backend/internal/errs"

	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
)

type payload struct {
	Count int `json:"count" query:"count"`
	err   error
}

func (p *payload) Validate() error { return p.err }

func bind(t *testing.T, body, contentType string, p *payload) *errs.HTTPError {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	req.Header.Set("Content-Type", contentType)
	err := BindAndValidate(echo.New().NewContext(req, httptest.NewRecorder()), p)
	var httpErr *errs.HTTPError
	require.ErrorAs(t, err, &httpErr)
	return httpErr
}

// Boilerplate problem 10: these inputs made the original index out of range.
func TestBindErrorsNeverPanic(t *testing.T) {
	for _, body := range []string{"{", `{"count":"x"}`, `[]`, `{"count":1e999}`} {
		require.Equal(t, http.StatusBadRequest, bind(t, body, "application/json", &payload{}).Status, body)
	}
}

// Boilerplate problem 13: an unexpected error type caused a panic.
func TestUnknownValidationErrorIsBadRequest(t *testing.T) {
	require.Equal(t, http.StatusBadRequest, bind(t, "{}", "application/json", &payload{err: errors.New("odd")}).Status)
}
