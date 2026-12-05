// Package apperror is the only error shape clients see: {"error": {"code", "message", "field", "details"}}.
package apperror

import "net/http"

type Error struct {
	Status  int    `json:"-"`
	Code    string `json:"code"`
	Message string `json:"message"`
	Field   string `json:"field,omitempty"`
	Details any    `json:"details,omitempty"`
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

func New(status int, code, message string) *Error {
	return &Error{Status: status, Code: code, Message: message}
}

func (e *Error) WithField(field string) *Error { cp := *e; cp.Field = field; return &cp }
func (e *Error) WithDetails(d any) *Error      { cp := *e; cp.Details = d; return &cp }

var (
	Unauthorized = New(http.StatusUnauthorized, "UNAUTHORIZED", "Please sign in to continue.")
	Forbidden    = New(http.StatusForbidden, "FORBIDDEN", "You do not have permission to do this.")
	NotFound     = New(http.StatusNotFound, "NOT_FOUND", "We could not find that.")
	RateLimited  = New(http.StatusTooManyRequests, "RATE_LIMITED", "Too many attempts. Please wait a few minutes and try again.")
	Conflicted   = New(http.StatusConflict, "CONFLICT", "This conflicts with existing data.")
)

func Invalid(message string) *Error { return New(http.StatusBadRequest, "VALIDATION_FAILED", message) }

func Conflict(code, message string) *Error { return New(http.StatusConflict, code, message) }

func Internal(message string) *Error { return New(http.StatusInternalServerError, "INTERNAL", message) }
