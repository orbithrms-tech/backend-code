// Package bootstrap is the browser-reachable twin of cmd/bootstrap: it exists so setting up (or
// resetting) the one local test company never requires a terminal. It wipes every existing
// tenant/company/user/role (not the global security.permissions catalog) and creates exactly one
// tenant, one company, the four standard tenant roles, and one SUPER_ADMIN user, then logs that
// user straight in. Only enabled in dev (see Handler.RegisterPublic / cfg.IsDev()) — this is a
// destructive, unauthenticated action and must never be reachable in production.
package bootstrap

import (
	"context"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"

	"crew-auth/internal/auth/authn"
	"crew-auth/internal/auth/users"
	"crew-auth/internal/platform/apperror"
	"crew-auth/internal/platform/phone"
)

type Service struct {
	db    *pgxpool.Pool
	authn *authn.Service
}

func NewService(db *pgxpool.Pool, authnSvc *authn.Service) *Service {
	return &Service{db: db, authn: authnSvc}
}

type Request struct {
	CompanyName   string `json:"companyName" binding:"required"`
	AdminFullName string `json:"adminFullName" binding:"required"`
	AdminEmail    string `json:"adminEmail" binding:"required"`
	AdminPassword string `json:"adminPassword" binding:"required"`
	AdminMobile   string `json:"adminMobile"`
}

var emailRe = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)

var roleKeys = []string{"SUPER_ADMIN", "COMPANY_ADMIN", "HR_MANAGER", "MANAGER", "EMPLOYEE"}

var hrManagedSchemas = map[string]bool{
	"workforce": true, "foundation": true,
	"attendance": true, "leaves": true,
	"compensation": true, "compliance": true, "payroll": true, "loans": true, "reimbursements": true,
	"recruit": true, "contractors": true, "workrequests": true,
}

var managerReadSchemas = map[string]bool{
	"workforce": true, "foundation": true,
	"attendance": true, "leaves": true,
	"productivity": true, "taskmanagement": true, "workrequests": true,
}

func grantRule(roleKey, schema, action string) bool {
	switch roleKey {
	case "SUPER_ADMIN":
		return false // superAdmin flag bypasses checks entirely; no grant rows needed
	case "COMPANY_ADMIN":
		return true
	case "HR_MANAGER":
		return hrManagedSchemas[schema]
	case "MANAGER":
		return managerReadSchemas[schema] && action == "read"
	default: // EMPLOYEE
		return false
	}
}

func (s *Service) Run(ctx context.Context, req Request) (*authn.LoginResult, error) {
	req.CompanyName = strings.TrimSpace(req.CompanyName)
	req.AdminFullName = strings.TrimSpace(req.AdminFullName)
	req.AdminEmail = strings.TrimSpace(strings.ToLower(req.AdminEmail))
	if req.CompanyName == "" {
		return nil, apperror.Invalid("Company name is required.").WithField("companyName")
	}
	if req.AdminFullName == "" {
		return nil, apperror.Invalid("Your name is required.").WithField("adminFullName")
	}
	if !emailRe.MatchString(req.AdminEmail) {
		return nil, apperror.Invalid("Enter a valid email address.").WithField("adminEmail")
	}
	if err := authn.ValidatePasswordPolicy(req.AdminPassword, req.AdminEmail); err != nil {
		return nil, err
	}
	var mobile *string
	if strings.TrimSpace(req.AdminMobile) != "" {
		e164, err := phone.Normalize(req.AdminMobile, "")
		if err != nil {
			return nil, apperror.Invalid("Enter a valid mobile number, with country code.").WithField("adminMobile")
		}
		mobile = &e164
	}

	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op once committed

	for _, stmt := range []string{
		"DELETE FROM security.user_sessions",
		"DELETE FROM security.user_role_assignments",
		"DELETE FROM security.role_permissions",
		"DELETE FROM security.roles",
		"DELETE FROM security.users",
		"DELETE FROM foundation.companies",
		"DELETE FROM foundation.tenants",
	} {
		if _, err := tx.Exec(ctx, stmt); err != nil {
			return nil, err
		}
	}

	var tenantID int64
	if err := tx.QueryRow(ctx, `
		INSERT INTO foundation.tenants (name, lifecycle_stage, start_date, end_date)
		VALUES ($1, 'CONVERTED', CURRENT_DATE, CURRENT_DATE + INTERVAL '1 year') RETURNING tenant_id`, req.CompanyName).Scan(&tenantID); err != nil {
		return nil, err
	}

	var companyID int64
	if err := tx.QueryRow(ctx, `
		INSERT INTO foundation.companies (tenant_id, code, legal_name)
		VALUES ($1, 'HQ', $2) RETURNING company_id`, tenantID, req.CompanyName).Scan(&companyID); err != nil {
		return nil, err
	}

	permRows, err := tx.Query(ctx, "SELECT perm_id, module, action FROM security.permissions WHERE is_active")
	if err != nil {
		return nil, err
	}
	type perm struct {
		id     int64
		schema string
		action string
	}
	var perms []perm
	for permRows.Next() {
		var p perm
		if err := permRows.Scan(&p.id, &p.schema, &p.action); err != nil {
			permRows.Close()
			return nil, err
		}
		perms = append(perms, p)
	}
	permRows.Close()
	if len(perms) == 0 {
		return nil, apperror.New(500, "RBAC_NOT_SEEDED", "The permission catalog is empty; run cmd/seedrbac first.")
	}

	roleIDs := map[string]int64{}
	var grantRoleIDs, grantPermIDs []int64
	for _, key := range roleKeys {
		var roleID int64
		if err := tx.QueryRow(ctx, `
			INSERT INTO security.roles (tenant_id, name, code, is_system, system_key)
			VALUES ($1, $2, $2, true, $2) RETURNING role_id`, tenantID, key).Scan(&roleID); err != nil {
			return nil, err
		}
		roleIDs[key] = roleID
		for _, p := range perms {
			if !grantRule(key, p.schema, p.action) {
				continue
			}
			grantRoleIDs = append(grantRoleIDs, roleID)
			grantPermIDs = append(grantPermIDs, p.id)
		}
	}
	if len(grantRoleIDs) > 0 {
		if _, err := tx.Exec(ctx, `
			INSERT INTO security.role_permissions (role_id, perm_id)
			SELECT * FROM unnest($1::bigint[], $2::bigint[])`, grantRoleIDs, grantPermIDs); err != nil {
			return nil, err
		}
	}

	hash, err := authn.HashPassword(req.AdminPassword)
	if err != nil {
		return nil, err
	}
	var u users.Users
	if err := tx.QueryRow(ctx, `
		INSERT INTO security.users (tenant_id, company_id, login_email, password_hash, status, user_code, full_name, mobile_number)
		VALUES ($1, $2, $3, $4, 'ACTIVE', 'ADMIN001', $5, $6)
		RETURNING user_id, tenant_id, employee_id, login_email, password_hash, status, created_at,
			updated_at, created_by, updated_by, token, mobile_number, company_id, user_code, full_name, is_debug`,
		tenantID, companyID, req.AdminEmail, hash, req.AdminFullName, mobile).Scan(
		&u.UserId, &u.TenantId, &u.EmployeeId, &u.LoginEmail, &u.PasswordHash, &u.Status, &u.CreatedAt,
		&u.UpdatedAt, &u.CreatedBy, &u.UpdatedBy, &u.Token, &u.MobileNumber, &u.CompanyId, &u.UserCode, &u.FullName, &u.IsDebug); err != nil {
		return nil, err
	}

	if _, err := tx.Exec(ctx, `INSERT INTO security.user_role_assignments (user_id, role_id) VALUES ($1, $2)`,
		u.UserId, roleIDs["SUPER_ADMIN"]); err != nil {
		return nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}

	return s.authn.IssueSession(ctx, &u, "", "WEB", "", "")
}
