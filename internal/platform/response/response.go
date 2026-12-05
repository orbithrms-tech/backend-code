// Package response writes the shared JSON envelope every handler uses.
package response

import (
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgconn"

	"crew-auth/internal/platform/apperror"
	"crew-auth/internal/platform/ctxkeys"
)

func OK(c *gin.Context, data any)      { c.JSON(http.StatusOK, gin.H{"data": data}) }
func Created(c *gin.Context, data any) { c.JSON(http.StatusCreated, gin.H{"data": data}) }
func NoContent(c *gin.Context)         { c.Status(http.StatusNoContent) }

// Fail writes err as the response. A known constraint violation from Postgres becomes a clean
// 400/409 the UI can show inline; anything else is logged and hidden behind a generic 500.
func Fail(c *gin.Context, err error) {
	var e *apperror.Error
	if errors.As(err, &e) {
		c.AbortWithStatusJSON(e.Status, gin.H{"error": e})
		return
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		if ae := translatePgError(pgErr); ae != nil {
			c.AbortWithStatusJSON(ae.Status, gin.H{"error": ae})
			return
		}
	}
	slog.ErrorContext(c.Request.Context(), "request failed",
		"err", err.Error(), "path", c.FullPath(), "requestId", ctxkeys.MetaFrom(c.Request.Context()).RequestID)
	c.AbortWithStatusJSON(http.StatusInternalServerError,
		gin.H{"error": apperror.Internal("Something went wrong on our side. Please try again.")})
}

// translatePgError turns the handful of constraint-violation SQLSTATEs that user input can
// trigger into a message safe to show directly in the UI. Anything else returns nil so the
// caller falls back to the generic, logged 500 (a schema/query bug, not a bad request).
func translatePgError(pg *pgconn.PgError) *apperror.Error {
	switch pg.Code {
	case "23505": // unique_violation
		return apperror.Conflict("DUPLICATE", "This already exists.")
	case "23503": // foreign_key_violation
		return apperror.Invalid("This refers to a record that doesn't exist.")
	case "23502": // not_null_violation
		field := snakeToCamel(pg.ColumnName)
		msg := "This field is required."
		if pg.ColumnName != "" {
			msg = humanize(pg.ColumnName) + " is required."
		}
		return apperror.Invalid(msg).WithField(field)
	case "22P02", "22007", "22008": // invalid_text_representation (bad enum/UUID/number), invalid datetime
		return apperror.Invalid("One of the values entered isn't valid for this field.")
	case "22001": // string_data_right_truncation
		return apperror.Invalid("One of the values entered is too long.")
	}
	return nil
}

func snakeToCamel(s string) string {
	parts := strings.Split(s, "_")
	for i := 1; i < len(parts); i++ {
		if parts[i] != "" {
			parts[i] = strings.ToUpper(parts[i][:1]) + parts[i][1:]
		}
	}
	return strings.Join(parts, "")
}

func humanize(s string) string {
	return strings.ReplaceAll(s, "_", " ")
}

func Bind(c *gin.Context, dst any) error {
	if err := c.ShouldBindJSON(dst); err != nil {
		return apperror.Invalid("Some fields are missing or invalid.").WithDetails(err.Error())
	}
	return nil
}

// BindOptional binds JSON only when a body was sent (used by PATCH-style callers).
func BindOptional(c *gin.Context, dst any) error {
	if c.Request.ContentLength == 0 {
		return nil
	}
	return Bind(c, dst)
}

// ParamInt64 parses a positive int64 path param (the common case: a bigserial id).
func ParamInt64(c *gin.Context, name string) (int64, error) {
	id, err := strconv.ParseInt(c.Param(name), 10, 64)
	if err != nil {
		return 0, apperror.Invalid("Invalid " + name + ".")
	}
	return id, nil
}

// ParamString returns a required, non-empty string path param.
func ParamString(c *gin.Context, name string) (string, error) {
	v := c.Param(name)
	if v == "" {
		return "", apperror.Invalid("Missing " + name + ".")
	}
	return v, nil
}
