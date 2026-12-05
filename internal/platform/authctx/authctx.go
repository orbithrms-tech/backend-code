// Package authctx carries the authenticated identity (JWT claims) through a request. It has no
// dependencies on any domain service so every package, including generated CRUD handlers, can
// import it without a cycle.
//
// The real security.users row already carries tenant_id/company_id/employee_id directly (unlike
// the earlier crew-auth prototype's accounts+users split), so one claims set is enough: there is
// no per-tenant list to pick from.
package authctx

import (
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"

	"crew-auth/internal/platform/apperror"
)

// Claims is the RS256 access token body, signed against security.users.user_id. Roles are
// computed once at login from security.user_role_assignments -> roles. Permission codes are
// NOT carried here: with 900+ rows in the permission catalog, a COMPANY_ADMIN's full grant list
// made the Authorization header large enough to trip "431 Request Header Fields Too Large" on
// every request. GET /auth/me loads the live permission list instead (see authn.Handler.me).
type Claims struct {
	jwt.RegisteredClaims
	UserID     int64    `json:"userId"`
	TenantID   *int64   `json:"tenantId,omitempty"`
	CompanyID  *int64   `json:"companyId,omitempty"`
	EmployeeID *int64   `json:"employeeId,omitempty"`
	SessionID  int64    `json:"sid"`
	Source     string   `json:"src"`
	Roles      []string `json:"roles,omitempty"`      // role system_key or name
	SuperAdmin bool     `json:"superAdmin,omitempty"` // bypasses permission checks entirely
}

const claimsKey = "authctx.claims"

func SetClaims(c *gin.Context, cl *Claims) { c.Set(claimsKey, cl) }

func GetClaims(c *gin.Context) *Claims {
	if v, ok := c.Get(claimsKey); ok {
		if cl, ok := v.(*Claims); ok {
			return cl
		}
	}
	return nil
}

// RequireTenantID returns the caller's tenant, or apperror.Forbidden if they have no tenant
// (e.g. a platform-level account with no company). Every tenant-scoped generated handler calls
// this before touching the database, so a request can never read or write another tenant's rows.
func RequireTenantID(c *gin.Context) (int64, error) {
	cl := GetClaims(c)
	if cl == nil || cl.TenantID == nil {
		return 0, apperror.Forbidden
	}
	return *cl.TenantID, nil
}
