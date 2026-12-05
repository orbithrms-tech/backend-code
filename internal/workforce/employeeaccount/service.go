// Package employeeaccount is the one hand-written flow that creates a workforce.employees row and,
// optionally in the same transaction, a linked security.users login (plus a role assignment) so a
// new hire can sign in immediately. Plain employee records with no login still go through the
// generated internal/workforce/employees CRUD.
package employeeaccount

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"crew-auth/internal/auth/authn"
	"crew-auth/internal/auth/users"
	"crew-auth/internal/platform/apperror"
	"crew-auth/internal/platform/phone"
	"crew-auth/internal/workforce/employees"
)

type Service struct {
	db *pgxpool.Pool
}

func NewService(db *pgxpool.Pool) *Service {
	return &Service{db: db}
}

type Request struct {
	Name              string  `json:"name" binding:"required"`
	EmployeeCode      *string `json:"employeeCode"`
	Gender            *string `json:"gender"`
	Dob               *string `json:"dob"` // YYYY-MM-DD
	WorkEmail         *string `json:"workEmail"`
	PersonalEmail     *string `json:"personalEmail"`
	PersonalPhone     *string `json:"personalPhone"`
	Doj               *string `json:"doj"` // YYYY-MM-DD
	EmploymentType    *string `json:"employmentType"`
	ManagerEmployeeId *int64  `json:"managerEmployeeId"`
	DepartmentId      *int64  `json:"departmentId"`
	OrgUnitId         *int64  `json:"orgUnitId"`
	LocationId        *int64  `json:"locationId"`
	CountryCode       *string `json:"countryCode"`
	MaritalStatus     *string `json:"maritalStatus"`
	FatherName        *string `json:"fatherName"`
	MotherName        *string `json:"motherName"`
	BloodGroup        *string `json:"bloodGroup"`
	Nationality       *string `json:"nationality"`

	// Optional: create a security.users login linked to this employee.
	CreateLogin bool    `json:"createLogin"`
	LoginEmail  *string `json:"loginEmail"` // defaults to WorkEmail
	Password    string  `json:"password"`
	RoleKey     *string `json:"roleKey"` // one of COMPANY_ADMIN, HR_MANAGER, MANAGER, EMPLOYEE; default EMPLOYEE
}

type Result struct {
	Employee *employees.Employees `json:"employee"`
	User     *users.Users         `json:"user,omitempty"`
}

var emailRe = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)

var validRoleKeys = map[string]bool{"COMPANY_ADMIN": true, "HR_MANAGER": true, "MANAGER": true, "EMPLOYEE": true}

func parseDate(s *string) (*time.Time, error) {
	if s == nil || strings.TrimSpace(*s) == "" {
		return nil, nil
	}
	t, err := time.Parse("2006-01-02", strings.TrimSpace(*s))
	if err != nil {
		return nil, apperror.Invalid("Dates must be in YYYY-MM-DD format.")
	}
	return &t, nil
}

func (s *Service) Create(ctx context.Context, tenantID, companyID int64, req Request) (*Result, error) {
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		return nil, apperror.Invalid("Employee name is required.").WithField("name")
	}
	dob, err := parseDate(req.Dob)
	if err != nil {
		return nil, err
	}
	doj, err := parseDate(req.Doj)
	if err != nil {
		return nil, err
	}
	if req.PersonalPhone != nil && strings.TrimSpace(*req.PersonalPhone) != "" {
		e164, err := phone.Normalize(*req.PersonalPhone, "")
		if err != nil {
			return nil, apperror.Invalid("Enter a valid mobile number, with country code.").WithField("personalPhone")
		}
		req.PersonalPhone = &e164
	} else {
		req.PersonalPhone = nil
	}

	roleKey := "EMPLOYEE"
	if req.RoleKey != nil && strings.TrimSpace(*req.RoleKey) != "" {
		roleKey = strings.ToUpper(strings.TrimSpace(*req.RoleKey))
	}
	var loginEmail string
	if req.CreateLogin {
		if req.LoginEmail != nil {
			loginEmail = strings.TrimSpace(strings.ToLower(*req.LoginEmail))
		} else if req.WorkEmail != nil {
			loginEmail = strings.TrimSpace(strings.ToLower(*req.WorkEmail))
		}
		if !emailRe.MatchString(loginEmail) {
			return nil, apperror.Invalid("A valid login email is required to create a login.").WithField("loginEmail")
		}
		if err := authn.ValidatePasswordPolicy(req.Password, loginEmail); err != nil {
			return nil, err
		}
		if !validRoleKeys[roleKey] {
			return nil, apperror.Invalid("Unknown role.").WithField("roleKey")
		}
		var exists bool
		if err := s.db.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM security.users WHERE login_email = $1)", loginEmail).Scan(&exists); err != nil {
			return nil, err
		}
		if exists {
			return nil, apperror.Conflict("EMAIL_TAKEN", "An account with this email already exists.")
		}
	}

	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op once committed

	const empCols = "employee_id, tenant_id, company_id, employee_code, name, gender, dob, work_email, personal_email, personal_phone, doj, employment_type, manager_employee_id, department_id, org_unit_id, location_id, country_code, marital_status, father_name, mother_name, blood_group, nationality, is_active, employment_status, created_at, updated_at"
	row := tx.QueryRow(ctx, `
		INSERT INTO workforce.employees (tenant_id, company_id, employee_code, name, gender, dob, work_email, personal_email, personal_phone, doj, employment_type, manager_employee_id, department_id, org_unit_id, location_id, country_code, marital_status, father_name, mother_name, blood_group, nationality)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21)
		RETURNING `+empCols,
		tenantID, companyID, req.EmployeeCode, req.Name, req.Gender, dob, req.WorkEmail, req.PersonalEmail, req.PersonalPhone, doj,
		req.EmploymentType, req.ManagerEmployeeId, req.DepartmentId, req.OrgUnitId, req.LocationId, req.CountryCode,
		req.MaritalStatus, req.FatherName, req.MotherName, req.BloodGroup, req.Nationality)

	var emp employees.Employees
	if err := row.Scan(&emp.EmployeeId, &emp.TenantId, &emp.CompanyId, &emp.EmployeeCode, &emp.Name, &emp.Gender, &emp.Dob,
		&emp.WorkEmail, &emp.PersonalEmail, &emp.PersonalPhone, &emp.Doj, &emp.EmploymentType, &emp.ManagerEmployeeId,
		&emp.DepartmentId, &emp.OrgUnitId, &emp.LocationId, &emp.CountryCode, &emp.MaritalStatus, &emp.FatherName,
		&emp.MotherName, &emp.BloodGroup, &emp.Nationality, &emp.IsActive, &emp.EmploymentStatus, &emp.CreatedAt, &emp.UpdatedAt); err != nil {
		return nil, err
	}

	result := &Result{Employee: &emp}

	if req.CreateLogin {
		var roleID int64
		err := tx.QueryRow(ctx, `SELECT role_id FROM security.roles WHERE tenant_id = $1 AND system_key = $2`, tenantID, roleKey).Scan(&roleID)
		if err != nil {
			return nil, apperror.New(500, "ROLE_NOT_FOUND", "Standard roles are missing for this tenant; run cmd/bootstrap first.")
		}
		hash, err := authn.HashPassword(req.Password)
		if err != nil {
			return nil, err
		}
		userCode := fmt.Sprintf("EMP%06d", emp.EmployeeId)
		var u users.Users
		err = tx.QueryRow(ctx, `
			INSERT INTO security.users (tenant_id, company_id, employee_id, login_email, password_hash, status, user_code, full_name)
			VALUES ($1, $2, $3, $4, $5, 'ACTIVE', $6, $7)
			RETURNING user_id, tenant_id, employee_id, login_email, password_hash, status, created_at,
				updated_at, created_by, updated_by, token, mobile_number, company_id, user_code, full_name, is_debug`,
			tenantID, companyID, emp.EmployeeId, loginEmail, hash, userCode, req.Name).Scan(
			&u.UserId, &u.TenantId, &u.EmployeeId, &u.LoginEmail, &u.PasswordHash, &u.Status, &u.CreatedAt,
			&u.UpdatedAt, &u.CreatedBy, &u.UpdatedBy, &u.Token, &u.MobileNumber, &u.CompanyId, &u.UserCode, &u.FullName, &u.IsDebug)
		if err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO security.user_role_assignments (user_id, role_id) VALUES ($1, $2)`, u.UserId, roleID); err != nil {
			return nil, err
		}
		result.User = &u
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return result, nil
}
