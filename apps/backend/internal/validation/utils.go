// Package validation binds and checks request payloads.
package validation

import (
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"

	"agent-sandboxing/backend/internal/errs"

	"github.com/go-playground/validator/v10"
	"github.com/labstack/echo/v4"
)

// Validatable is a request payload that can check itself.
type Validatable interface {
	Validate() error
}

type CustomValidationError struct {
	Field   string
	Message string
}

type CustomValidationErrors []CustomValidationError

func (c CustomValidationErrors) Error() string { return "Validation failed" }

// BindAndValidate fills payload from the request and checks it.
func BindAndValidate(c echo.Context, payload Validatable) error {
	if err := c.Bind(payload); err != nil {
		return bindError(err)
	}
	if err := payload.Validate(); err != nil {
		msg, fields := extractValidationErrors(err)
		return errs.NewBadRequestError(msg, true, nil, fields, nil)
	}
	return nil
}

// bindError uses typed errors. The boilerplate split the error text and could panic.
func bindError(err error) error {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return errs.NewTooLargeError("Request body is too large")
	}
	var bindErr *echo.BindingError
	if errors.As(err, &bindErr) {
		return errs.NewBadRequestError("Invalid request", true, nil,
			[]errs.FieldError{{Field: bindErr.Field, Error: "has an invalid value"}}, nil)
	}
	var httpErr *echo.HTTPError
	if errors.As(err, &httpErr) && httpErr.Code != http.StatusBadRequest {
		return httpErr
	}
	return errs.NewBadRequestError("The request body or parameters could not be read", false, nil, nil, nil)
}

func extractValidationErrors(err error) (string, []errs.FieldError) {
	const failed = "Validation failed"
	var custom CustomValidationErrors
	if errors.As(err, &custom) {
		fields := make([]errs.FieldError, 0, len(custom))
		for _, e := range custom {
			fields = append(fields, errs.FieldError{Field: e.Field, Error: e.Message})
		}
		return failed, fields
	}
	var tagged validator.ValidationErrors
	if errors.As(err, &tagged) {
		fields := make([]errs.FieldError, 0, len(tagged))
		for _, e := range tagged {
			fields = append(fields, errs.FieldError{Field: strings.ToLower(e.Field()), Error: message(e)})
		}
		return failed, fields
	}
	// Any other error type is a safe, generic answer rather than a panic.
	return failed, nil
}

func message(e validator.FieldError) string {
	unit := ""
	if e.Type().Kind() == reflect.String {
		unit = " characters"
	}
	switch e.Tag() {
	case "required":
		return "is required"
	case "min":
		return fmt.Sprintf("must be at least %s%s", e.Param(), unit)
	case "max":
		return fmt.Sprintf("must not exceed %s%s", e.Param(), unit)
	case "oneof":
		return "must be one of: " + e.Param()
	case "uuid":
		return "must be a valid UUID"
	default:
		return "is invalid (" + e.Tag() + ")"
	}
}
