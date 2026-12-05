package authn

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"crew-auth/internal/auth/users"
	"crew-auth/internal/platform/apperror"
	"crew-auth/internal/platform/authctx"
	"crew-auth/internal/platform/ctxkeys"
	"crew-auth/internal/platform/secure"
)

type Service struct {
	db       *pgxpool.Pool
	tokens   *TokenIssuer
	userRepo *users.Repository
}

func NewService(db *pgxpool.Pool, tokens *TokenIssuer) *Service {
	return &Service{db: db, tokens: tokens, userRepo: users.NewRepository(db)}
}

var ErrInvalidCredentials = apperror.New(401, "INVALID_CREDENTIALS", "Incorrect email/phone or password.")

type LoginResult struct {
	AccessToken  string       `json:"accessToken"`
	RefreshToken string       `json:"refreshToken"`
	ExpiresAt    time.Time    `json:"expiresAt"`
	User         *users.Users `json:"user"`
}

// findByLoginIdentifier looks up security.users by login_email or mobile_number. The generated
// Repository only supports lookup by primary key, so this hand-written query covers the one
// extra access pattern the login flow needs.
func (s *Service) findByLoginIdentifier(ctx context.Context, identifier string) (*users.Users, error) {
	row := s.db.QueryRow(ctx, `
		SELECT user_id, tenant_id, employee_id, login_email, password_hash, status, created_at,
			updated_at, created_by, updated_by, token, mobile_number, company_id, user_code,
			full_name, is_debug
		FROM security.users WHERE login_email = $1 OR mobile_number = $1
		ORDER BY user_id LIMIT 1`, identifier)
	var u users.Users
	err := row.Scan(&u.UserId, &u.TenantId, &u.EmployeeId, &u.LoginEmail, &u.PasswordHash, &u.Status,
		&u.CreatedAt, &u.UpdatedAt, &u.CreatedBy, &u.UpdatedBy, &u.Token, &u.MobileNumber,
		&u.CompanyId, &u.UserCode, &u.FullName, &u.IsDebug)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

// loadAccess computes the role names and permission codes to embed in the access token. It is
// read once at login/refresh, not per request, so a role or permission change takes effect on
// the user's next token — see internal/platform/rbac for the enforcement side.
func (s *Service) loadAccess(ctx context.Context, userID int64) (roles []string, perms []string, superAdmin bool, err error) {
	roleRows, err := s.db.Query(ctx, `
		SELECT r.role_id, COALESCE(r.system_key, r.code, r.name)
		FROM security.user_role_assignments ura
		JOIN security.roles r ON r.role_id = ura.role_id
		WHERE ura.user_id = $1`, userID)
	if err != nil {
		return nil, nil, false, err
	}
	var roleIDs []int64
	for roleRows.Next() {
		var id int64
		var key string
		if err := roleRows.Scan(&id, &key); err != nil {
			roleRows.Close()
			return nil, nil, false, err
		}
		roleIDs = append(roleIDs, id)
		roles = append(roles, key)
		if key == "SUPER_ADMIN" {
			superAdmin = true
		}
	}
	roleRows.Close()
	if len(roleIDs) == 0 {
		return roles, perms, superAdmin, nil
	}

	permRows, err := s.db.Query(ctx, `
		SELECT DISTINCT p.code
		FROM security.role_permissions rp
		JOIN security.permissions p ON p.perm_id = rp.perm_id
		WHERE rp.role_id = ANY($1)`, roleIDs)
	if err != nil {
		return nil, nil, false, err
	}
	defer permRows.Close()
	for permRows.Next() {
		var code string
		if err := permRows.Scan(&code); err != nil {
			return nil, nil, false, err
		}
		perms = append(perms, code)
	}
	return roles, perms, superAdmin, permRows.Err()
}

func (s *Service) Login(ctx context.Context, identifier, password, deviceID, clientType, ip, ua string) (*LoginResult, error) {
	u, err := s.findByLoginIdentifier(ctx, identifier)
	if err != nil {
		return nil, err
	}
	if u == nil || u.PasswordHash == nil {
		_, _ = VerifyPassword(password, dummyHash()) // keep timing constant whether or not the user exists
		return nil, ErrInvalidCredentials
	}
	ok, err := VerifyPassword(password, *u.PasswordHash)
	if err != nil || !ok {
		return nil, ErrInvalidCredentials
	}
	return s.IssueSession(ctx, u, deviceID, clientType, ip, ua)
}

// IssueSession creates a session row and signs an access token for an already-authenticated user
// (password already checked, or the user was just created by the signup flow). Shared by Login
// and by internal/auth/signup so both paths stay consistent.
func (s *Service) IssueSession(ctx context.Context, u *users.Users, deviceID, clientType, ip, ua string) (*LoginResult, error) {
	refreshToken := secure.RandomToken(32)
	refreshHash := secure.SHA256Hex(refreshToken)
	expires := time.Now().UTC().Add(30 * 24 * time.Hour)

	var sessionID int64
	err := s.db.QueryRow(ctx, `
		INSERT INTO security.user_sessions (user_id, client_type, device_id, refresh_hash, created_at, expires_at, ip_address, user_agent)
		VALUES ($1, $2, $3, $4, now(), $5, $6, $7) RETURNING session_id`,
		u.UserId, clientType, deviceID, refreshHash, expires, ip, ua).Scan(&sessionID)
	if err != nil {
		return nil, err
	}

	// Permissions are deliberately NOT carried in the token: with 900+ permissions in the catalog
	// a COMPANY_ADMIN's full grant list made the Authorization header large enough to trip
	// "431 Request Header Fields Too Large" on every single request. /auth/me loads them live
	// from loadAccess instead (see handler.go), and route-level RBAC is disabled for now anyway.
	roles, _, superAdmin, err := s.loadAccess(ctx, u.UserId)
	if err != nil {
		return nil, err
	}
	claims := &authctx.Claims{UserID: u.UserId, TenantID: u.TenantId, CompanyID: u.CompanyId, EmployeeID: u.EmployeeId,
		SessionID: sessionID, Source: clientType, Roles: roles, SuperAdmin: superAdmin}
	access, exp, err := s.tokens.Sign(claims)
	if err != nil {
		return nil, err
	}
	return &LoginResult{AccessToken: access, RefreshToken: refreshToken, ExpiresAt: exp, User: u}, nil
}

// Refresh verifies and rotates a refresh token, returning a fresh access token (and a fresh
// refresh token, since each one is single-use).
func (s *Service) Refresh(ctx context.Context, refreshToken, clientType string) (*LoginResult, error) {
	hash := secure.SHA256Hex(refreshToken)
	var sessionID, userID int64
	var tenantID, companyID, employeeID *int64
	var expiresAt time.Time
	err := s.db.QueryRow(ctx, `
		SELECT s.session_id, s.user_id, u.tenant_id, u.company_id, u.employee_id, s.expires_at
		FROM security.user_sessions s JOIN security.users u ON u.user_id = s.user_id
		WHERE s.refresh_hash = $1 AND s.revoked_at IS NULL`, hash).
		Scan(&sessionID, &userID, &tenantID, &companyID, &employeeID, &expiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, apperror.Unauthorized
	}
	if err != nil {
		return nil, err
	}
	if time.Now().UTC().After(expiresAt) {
		return nil, apperror.Unauthorized
	}

	newRefresh := secure.RandomToken(32)
	newHash := secure.SHA256Hex(newRefresh)
	newExpires := time.Now().UTC().Add(30 * 24 * time.Hour)
	if _, err := s.db.Exec(ctx, `UPDATE security.user_sessions SET refresh_hash = $1, expires_at = $2, updated_at = now() WHERE session_id = $3`,
		newHash, newExpires, sessionID); err != nil {
		return nil, err
	}

	roles, _, superAdmin, err := s.loadAccess(ctx, userID)
	if err != nil {
		return nil, err
	}
	claims := &authctx.Claims{UserID: userID, TenantID: tenantID, CompanyID: companyID, EmployeeID: employeeID,
		SessionID: sessionID, Source: clientType, Roles: roles, SuperAdmin: superAdmin}
	access, exp, err := s.tokens.Sign(claims)
	if err != nil {
		return nil, err
	}
	return &LoginResult{AccessToken: access, RefreshToken: newRefresh, ExpiresAt: exp}, nil
}

func (s *Service) Logout(ctx context.Context, sessionID int64) error {
	_, err := s.db.Exec(ctx, `UPDATE security.user_sessions SET revoked_at = now() WHERE session_id = $1 AND revoked_at IS NULL`, sessionID)
	return err
}

func (s *Service) Me(ctx context.Context, tenantID, userID int64) (*users.Users, error) {
	u, err := s.userRepo.Get(ctx, tenantID, userID)
	if errors.Is(err, users.ErrNotFound) {
		return nil, apperror.NotFound
	}
	return u, err
}

func (s *Service) Identity(c *authctx.Claims) ctxkeys.Identity {
	return ctxkeys.Identity{UserID: c.UserID, TenantID: c.TenantID, CompanyID: c.CompanyID, EmployeeID: c.EmployeeID, SessionID: c.SessionID}
}
