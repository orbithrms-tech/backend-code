// Package signup is the one hand-written flow that creates a brand new company: a
// foundation.tenants + foundation.companies pair, the four standard system roles for that tenant
// (seeded from the global security.permissions catalog — see cmd/seedrbac), and the first
// security.users row (Company Admin), then logs that admin straight in.
package signup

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
	CountryCode   string `json:"countryCode"`
}

var emailRe = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)

// roleKeys are the four standard roles created for every new tenant. Grants are computed from
// the global permission catalog by grantRule below, not hand-typed per role.
var roleKeys = []string{"COMPANY_ADMIN", "HR_MANAGER", "MANAGER", "EMPLOYEE"}

// hrManagedSchemas are the modules HR_MANAGER gets full read+manage access to, beyond
// workforce/foundation: people-adjacent data (pay, leave, hiring, contractors, approvals).
var hrManagedSchemas = map[string]bool{
	"workforce": true, "foundation": true,
	"attendance": true, "leaves": true,
	"compensation": true, "compliance": true, "payroll": true, "loans": true, "reimbursements": true,
	"recruit": true, "contractors": true, "workrequests": true,
}

// managerReadSchemas are what MANAGER can read (never write) about their own tenant: team and
// attendance/leave/task data needed to review and approve requests.
var managerReadSchemas = map[string]bool{
	"workforce": true, "foundation": true,
	"attendance": true, "leaves": true,
	"productivity": true, "taskmanagement": true, "workrequests": true,
}

// grantRule decides whether roleKey gets a permission on (schema, table, action). This is the
// whole access model for the launch: edit it here rather than hand-editing role_permissions rows.
func grantRule(roleKey, schema, action string) bool {
	switch roleKey {
	case "COMPANY_ADMIN":
		return true // full access to every table, within their tenant
	case "HR_MANAGER":
		return hrManagedSchemas[schema] // security.* and other product modules stay admin-only
	case "MANAGER":
		return managerReadSchemas[schema] && action == "read"
	default: // EMPLOYEE: no generic table access; self-service only via /auth/me
		return false
	}
}

func (s *Service) Signup(ctx context.Context, req Request) (*authn.LoginResult, error) {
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
	country := strings.ToUpper(strings.TrimSpace(req.CountryCode))
	if country == "" {
		country = "IN"
	}

	var exists bool
	if err := s.db.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM security.users WHERE login_email = $1)", req.AdminEmail).Scan(&exists); err != nil {
		return nil, err
	}
	if exists {
		return nil, apperror.Conflict("EMAIL_TAKEN", "An account with this email already exists.")
	}

	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op once committed

	var tenantID int64
	err = tx.QueryRow(ctx, `
		INSERT INTO foundation.tenants (name, lifecycle_stage, start_date, end_date)
		VALUES ($1, 'ON_TRIAL', CURRENT_DATE, CURRENT_DATE + INTERVAL '30 days')
		RETURNING tenant_id`, req.CompanyName).Scan(&tenantID)
	if err != nil {
		return nil, err
	}

	var companyID int64
	err = tx.QueryRow(ctx, `
		INSERT INTO foundation.companies (tenant_id, code, legal_name)
		VALUES ($1, 'HQ', $2) RETURNING company_id`, tenantID, req.CompanyName).Scan(&companyID)
	if err != nil {
		return nil, err
	}

	// Every (schema, table, action) in the global catalog, used to compute each role's grants.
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
		return nil, apperror.New(500, "RBAC_NOT_SEEDED", "The permission catalog is empty; run cmd/seedrbac before signups can work.")
	}

	roleIDs := map[string]int64{}
	var grantRoleIDs, grantPermIDs []int64
	for _, key := range roleKeys {
		var roleID int64
		err = tx.QueryRow(ctx, `
			INSERT INTO security.roles (tenant_id, name, code, is_system, system_key)
			VALUES ($1, $2, $2, true, $2) RETURNING role_id`, tenantID, key).Scan(&roleID)
		if err != nil {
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
	// One round-trip for every grant across all roles, instead of one round-trip per grant
	// (which, at 900+ permissions in the catalog, took 70-100s over Neon's network latency).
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
	err = tx.QueryRow(ctx, `
		INSERT INTO security.users (tenant_id, company_id, login_email, password_hash, status, user_code, full_name, mobile_number)
		VALUES ($1, $2, $3, $4, 'ACTIVE', 'ADMIN001', $5, $6)
		RETURNING user_id, tenant_id, employee_id, login_email, password_hash, status, created_at,
			updated_at, created_by, updated_by, token, mobile_number, company_id, user_code, full_name, is_debug`,
		tenantID, companyID, req.AdminEmail, hash, req.AdminFullName, mobile).Scan(
		&u.UserId, &u.TenantId, &u.EmployeeId, &u.LoginEmail, &u.PasswordHash, &u.Status, &u.CreatedAt,
		&u.UpdatedAt, &u.CreatedBy, &u.UpdatedBy, &u.Token, &u.MobileNumber, &u.CompanyId, &u.UserCode, &u.FullName, &u.IsDebug)
	if err != nil {
		return nil, err
	}

	if _, err := tx.Exec(ctx, `INSERT INTO security.user_role_assignments (user_id, role_id) VALUES ($1, $2)`,
		u.UserId, roleIDs["COMPANY_ADMIN"]); err != nil {
		return nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}

	return s.authn.IssueSession(ctx, &u, "", "WEB", "", "")
}
