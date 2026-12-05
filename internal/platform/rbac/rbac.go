// Package rbac is the one enforcement point generated handlers wrap every permission-gated route
// with. The permission-code model (code = "{schema}.{table}.read|manage") is disabled for now —
// the user is bringing a reference RBAC design from a prior project; until that lands, Require
// only checks that the caller is signed in, same as every other module's routes.
//
// To re-enable code-based enforcement, restore the commented block below.
package rbac

import (
	"github.com/gin-gonic/gin"

	"crew-auth/internal/platform/apperror"
	"crew-auth/internal/platform/authctx"
	"crew-auth/internal/platform/response"
)

// Require currently only checks the caller is authenticated; code is accepted (and still unused)
// so every generated call site keeps compiling once the real model is dropped in.
func Require(code string) gin.HandlerFunc { //nolint:revive // code kept for the pending redesign
	return func(c *gin.Context) {
		claims := authctx.GetClaims(c)
		if claims == nil {
			response.Fail(c, apperror.Unauthorized)
			c.Abort()
			return
		}
		// Disabled pending reference RBAC design:
		// if !claims.Has(code) {
		// 	response.Fail(c, apperror.Forbidden)
		// 	c.Abort()
		// 	return
		// }
		c.Next()
	}
}
