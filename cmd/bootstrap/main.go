// cmd/bootstrap replaces the old self-serve /signup flow for local testing. In the real product a
// company is created by the Sales team through the CRM, not by the company itself — this script is
// the manual stand-in for that until the CRM module exists.
//
// It wipes every existing tenant/company/user/role (NOT the global security.permissions catalog,
// which cmd/seedrbac owns) and creates exactly one tenant, one company, the four standard tenant
// roles (so "add employee with login" keeps working), and one SUPER_ADMIN user who can sign in
// immediately.
//
// Usage (from backend/):
//
//	go run ./cmd/bootstrap -company "Acme Inc" -name "Jane Doe" -email jane@acme.com -password "Str0ng!Pass123"
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"strings"

	"crew-auth/internal/auth/authn"
	"crew-auth/internal/platform/config"
	"crew-auth/internal/platform/database"
)

// roleKeys are the four standard roles every tenant gets, same as the old signup flow, plus
// SUPER_ADMIN for the one bootstrap user (superAdmin bypasses permission checks entirely, so it
// gets no explicit grants).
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

func main() {
	company := flag.String("company", "Orbit Demo Co", "Company (and tenant) name")
	fullName := flag.String("name", "Super Admin", "The admin user's full name")
	email := flag.String("email", "admin@orbit.test", "The admin user's login email")
	password := flag.String("password", "Orbit@12345", "The admin user's login password")
	mobile := flag.String("mobile", "", "Optional E.164 mobile number")
	flag.Parse()

	email2 := strings.TrimSpace(strings.ToLower(*email))
	if err := authn.ValidatePasswordPolicy(*password, email2); err != nil {
		log.Fatal("password: ", err)
	}

	cfg, err := config.Load()
	if err != nil {
		log.Fatal(err)
	}
	ctx := context.Background()
	pool, err := database.OpenPostgres(ctx, cfg.DatabaseURL)
	if err != nil {
		log.Fatal(err)
	}
	defer pool.Close()

	tx, err := pool.Begin(ctx)
	if err != nil {
		log.Fatal(err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op once committed

	fmt.Println("wiping existing tenants/companies/users/roles...")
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
			log.Fatal(stmt, ": ", err)
		}
	}

	// CONVERTED (not ON_TRIAL): this stands in for a company onboarded by Sales via the CRM,
	// already a paying customer, not a self-serve trial signup.
	var tenantID int64
	if err := tx.QueryRow(ctx, `
		INSERT INTO foundation.tenants (name, lifecycle_stage, start_date, end_date)
		VALUES ($1, 'CONVERTED', CURRENT_DATE, CURRENT_DATE + INTERVAL '1 year') RETURNING tenant_id`, *company).Scan(&tenantID); err != nil {
		log.Fatal("insert tenant: ", err)
	}

	var companyID int64
	if err := tx.QueryRow(ctx, `
		INSERT INTO foundation.companies (tenant_id, code, legal_name)
		VALUES ($1, 'HQ', $2) RETURNING company_id`, tenantID, *company).Scan(&companyID); err != nil {
		log.Fatal("insert company: ", err)
	}

	permRows, err := tx.Query(ctx, "SELECT perm_id, module, action FROM security.permissions WHERE is_active")
	if err != nil {
		log.Fatal(err)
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
			log.Fatal(err)
		}
		perms = append(perms, p)
	}
	permRows.Close()
	if len(perms) == 0 {
		log.Fatal("security.permissions is empty; run cmd/seedrbac first")
	}

	roleIDs := map[string]int64{}
	var grantRoleIDs, grantPermIDs []int64
	for _, key := range roleKeys {
		var roleID int64
		if err := tx.QueryRow(ctx, `
			INSERT INTO security.roles (tenant_id, name, code, is_system, system_key)
			VALUES ($1, $2, $2, true, $2) RETURNING role_id`, tenantID, key).Scan(&roleID); err != nil {
			log.Fatal("insert role ", key, ": ", err)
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
			log.Fatal("insert role_permissions: ", err)
		}
	}

	hash, err := authn.HashPassword(*password)
	if err != nil {
		log.Fatal(err)
	}
	var mobilePtr *string
	if strings.TrimSpace(*mobile) != "" {
		mobilePtr = mobile
	}
	var userID int64
	if err := tx.QueryRow(ctx, `
		INSERT INTO security.users (tenant_id, company_id, login_email, password_hash, status, user_code, full_name, mobile_number)
		VALUES ($1, $2, $3, $4, 'ACTIVE', 'ADMIN001', $5, $6)
		RETURNING user_id`, tenantID, companyID, email2, hash, *fullName, mobilePtr).Scan(&userID); err != nil {
		log.Fatal("insert user: ", err)
	}

	if _, err := tx.Exec(ctx, `INSERT INTO security.user_role_assignments (user_id, role_id) VALUES ($1, $2)`,
		userID, roleIDs["SUPER_ADMIN"]); err != nil {
		log.Fatal("assign role: ", err)
	}

	if err := tx.Commit(ctx); err != nil {
		log.Fatal(err)
	}

	fmt.Println()
	fmt.Println("done. sign in with:")
	fmt.Println("  email:   ", email2)
	fmt.Println("  password:", *password)
	fmt.Println("  tenant_id:", tenantID, " company_id:", companyID, " user_id:", userID)
}
