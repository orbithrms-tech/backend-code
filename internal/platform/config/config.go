// Package config loads environment-driven configuration. Secrets never live in the repo.
package config

// NOTE: this file was ported from the earlier crew-auth prototype and adapted to the finalized
// HRMS schema. Google/Microsoft OAuth and TOTP MFA config remain here because the fields are
// harmless if unused, but the real security.users table has no oauth_identities or mfa columns
// yet, so those flows are not wired in the new auth module (see internal/auth/user).

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/joho/godotenv"
)

type Config struct {
	Env      string
	HTTPAddr string

	DatabaseURL string
	RedisURL    string

	JWTPrivateKeyPath string
	JWTKeyID          string
	JWTIssuer         string
	AccessTTL         time.Duration
	RefreshTTL        time.Duration // staff sessions
	AdminRefreshTTL   time.Duration // sessions of privileged users (PRD A1.12)

	OTPTTL       time.Duration
	OTPLength    int
	OTPSendLimit int // per target per purpose per 5 minutes (PRD A1.1)

	EncryptionKey []byte // 32 bytes, AES-256-GCM for TOTP secrets
	TOTPIssuer    string

	AppBaseURL        string
	OAuthRedirectBase string // frontend callback base, e.g. http://localhost:3000/auth/callback

	GoogleClientID     string
	GoogleClientSecret string

	MicrosoftClientID     string
	MicrosoftClientSecret string
	MicrosoftTenant       string // "common", "organizations", "consumers" or a tenant GUID

	CookieSecure   bool
	CORSOrigins    []string
	TrustedProxies []string
	DefaultCountry string
}

func (c *Config) IsDev() bool { return c.Env == "development" }

func Load() (*Config, error) {
	_ = godotenv.Load()

	c := &Config{
		Env:      env("APP_ENV", "development"),
		HTTPAddr: env("HTTP_ADDR", ":8080"),

		DatabaseURL: env("DATABASE_URL", "postgres://crew:crew@localhost:5432/crew_auth?sslmode=disable"),
		RedisURL:    env("REDIS_URL", "redis://localhost:6379/0"),

		JWTPrivateKeyPath: env("JWT_PRIVATE_KEY_PATH", "./keys/jwt_private.pem"),
		JWTKeyID:          env("JWT_KEY_ID", "crew-auth-1"),
		JWTIssuer:         env("JWT_ISSUER", "orbit-hrms"),
		AccessTTL:         dur("ACCESS_TOKEN_TTL", 15*time.Minute),
		RefreshTTL:        dur("REFRESH_TOKEN_TTL", 30*24*time.Hour),
		AdminRefreshTTL:   dur("ADMIN_REFRESH_TOKEN_TTL", 7*24*time.Hour),

		OTPTTL:       dur("OTP_TTL", 5*time.Minute),
		OTPLength:    integer("OTP_LENGTH", 6),
		OTPSendLimit: integer("OTP_SEND_LIMIT", 5),

		TOTPIssuer: env("TOTP_ISSUER", "Orbit HRMS"),

		AppBaseURL:        env("APP_BASE_URL", "http://localhost:3000"),
		OAuthRedirectBase: env("OAUTH_REDIRECT_BASE", "http://localhost:3000/auth/callback"),

		GoogleClientID:     os.Getenv("GOOGLE_CLIENT_ID"),
		GoogleClientSecret: os.Getenv("GOOGLE_CLIENT_SECRET"),

		MicrosoftClientID:     os.Getenv("MICROSOFT_CLIENT_ID"),
		MicrosoftClientSecret: os.Getenv("MICROSOFT_CLIENT_SECRET"),
		MicrosoftTenant:       env("MICROSOFT_TENANT", "common"),

		CookieSecure:   boolean("COOKIE_SECURE", false),
		CORSOrigins:    list("CORS_ORIGINS", "http://localhost:3000"),
		TrustedProxies: list("TRUSTED_PROXIES", ""),
		DefaultCountry: strings.ToUpper(env("DEFAULT_COUNTRY", "IN")),
	}

	key := os.Getenv("DATA_ENCRYPTION_KEY")
	switch {
	case key != "":
		b, err := base64.StdEncoding.DecodeString(key)
		if err != nil || len(b) != 32 {
			return nil, errors.New("DATA_ENCRYPTION_KEY must be 32 bytes, base64 encoded")
		}
		c.EncryptionKey = b
	case c.IsDev():
		sum := sha256.Sum256([]byte("crew-auth-development-only-key"))
		c.EncryptionKey = sum[:]
		slog.Warn("DATA_ENCRYPTION_KEY not set; using a fixed development key")
	default:
		return nil, errors.New("DATA_ENCRYPTION_KEY is required outside development")
	}

	if !c.IsDev() && !c.CookieSecure {
		return nil, errors.New("COOKIE_SECURE must be true outside development")
	}
	if c.OTPLength < 4 || c.OTPLength > 8 {
		return nil, fmt.Errorf("OTP_LENGTH must be between 4 and 8, got %d", c.OTPLength)
	}
	return c, nil
}

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func dur(k string, def time.Duration) time.Duration {
	if v := os.Getenv(k); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
		slog.Warn("invalid duration, using default", "key", k, "value", v)
	}
	return def
}

func integer(k string, def int) int {
	if v := os.Getenv(k); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func boolean(k string, def bool) bool {
	if v := os.Getenv(k); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	return def
}

func list(k, def string) []string {
	raw := env(k, def)
	var out []string
	for _, p := range strings.Split(raw, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
