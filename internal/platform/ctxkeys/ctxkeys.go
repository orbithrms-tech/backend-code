// Package ctxkeys carries small per-request values (request id, ip, auth identity) through
// context.Context without creating import cycles between platform and domain packages.
package ctxkeys

import "context"

// Meta is per-request context used by logging and audit.
type Meta struct {
	RequestID string
	IP        string
	UserAgent string
	Source    string // WEB, APP, VISION, CONNECTOR
}

type metaKey struct{}

func WithMeta(ctx context.Context, m Meta) context.Context {
	return context.WithValue(ctx, metaKey{}, m)
}

func MetaFrom(ctx context.Context) Meta {
	if m, ok := ctx.Value(metaKey{}).(Meta); ok {
		return m
	}
	return Meta{Source: "WEB"}
}

// Identity is the authenticated caller, set by the auth middleware after verifying the JWT
// against security.users. tenant_id/company_id/employee_id are nullable in the schema, hence
// pointers: a super-admin user can have tenant_id/company_id NULL.
type Identity struct {
	UserID     int64
	TenantID   *int64
	CompanyID  *int64
	EmployeeID *int64
	SessionID  int64
}

type identityKey struct{}

func WithIdentity(ctx context.Context, id Identity) context.Context {
	return context.WithValue(ctx, identityKey{}, id)
}

func IdentityFrom(ctx context.Context) (Identity, bool) {
	id, ok := ctx.Value(identityKey{}).(Identity)
	return id, ok
}
