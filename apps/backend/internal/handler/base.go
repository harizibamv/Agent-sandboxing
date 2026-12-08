// Package handler holds the thin HTTP handlers.
package handler

import (
	"net/http"

	"agent-sandboxing/backend/internal/validation"

	"github.com/labstack/echo/v4"
)

// request is a pointer to a payload type that can check itself.
type request[T any] interface {
	*T
	validation.Validatable
}

// Handle binds, validates, calls fn and writes JSON.
//
// It allocates a new payload for every request. The boilerplate bound all requests into one shared
// pointer, so requests raced and omitted fields kept another user's values.
func Handle[T any, P request[T], Res any](status int, fn func(c echo.Context, req P) (Res, error)) echo.HandlerFunc {
	return func(c echo.Context) error {
		req := P(new(T))
		if err := validation.BindAndValidate(c, req); err != nil {
			return err
		}
		res, err := fn(c, req)
		if err != nil {
			return err
		}
		if status == http.StatusNoContent {
			return c.NoContent(status)
		}
		return c.JSON(status, res)
	}
}
