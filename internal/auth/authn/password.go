// Package authn is the hand-written login/session layer on top of the generated security.users
// and security.user_sessions CRUD. It owns everything the generator cannot: password hashing,
// JWT issuance, session rotation. Ported from the earlier crew-auth prototype and adapted to the
// finalized schema (no accounts/users split: one security.users row per person per tenant).
package authn

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"unicode"

	"golang.org/x/crypto/argon2"

	"crew-auth/internal/platform/apperror"
)

// Argon2id parameters (OWASP baseline: m=64 MiB, t=3, p=2).
const (
	argonTime    uint32 = 3
	argonMemory  uint32 = 64 * 1024
	argonThreads uint8  = 2
	argonKeyLen  uint32 = 32
	argonSaltLen        = 16
)

func HashPassword(pw string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(pw), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

func VerifyPassword(pw, encoded string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, errors.New("unsupported password hash")
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil {
		return false, err
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, err
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false, err
	}
	got := argon2.IDKey([]byte(pw), salt, t, m, p, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

var (
	dummyOnce sync.Once
	dummy     string
)

// dummyHash is verified against when no account matches, so response time does not reveal
// whether a login identifier is registered.
func dummyHash() string {
	dummyOnce.Do(func() { dummy, _ = HashPassword("crew-dummy-password-for-timing") })
	return dummy
}

var commonPasswords = map[string]bool{
	"password123": true, "password1234": true, "1234567890": true, "qwertyuiop": true,
	"iloveyou123": true, "welcome@123": true, "admin@12345": true, "india@12345": true,
}

// ValidatePasswordPolicy: 10-128 characters, at least 3 of 4 character classes, not common.
func ValidatePasswordPolicy(pw, identifier string) error {
	if len(pw) < 10 {
		return apperror.Invalid("Use at least 10 characters.").WithField("password")
	}
	if len(pw) > 128 {
		return apperror.Invalid("Use at most 128 characters.").WithField("password")
	}
	var lower, upper, digit, other bool
	for _, r := range pw {
		switch {
		case unicode.IsLower(r):
			lower = true
		case unicode.IsUpper(r):
			upper = true
		case unicode.IsDigit(r):
			digit = true
		default:
			other = true
		}
	}
	classes := 0
	for _, b := range []bool{lower, upper, digit, other} {
		if b {
			classes++
		}
	}
	if classes < 3 {
		return apperror.Invalid("Mix at least three of: lowercase, uppercase, numbers, symbols.").WithField("password")
	}
	l := strings.ToLower(pw)
	if commonPasswords[l] || (identifier != "" && strings.Contains(l, strings.ToLower(strings.Split(identifier, "@")[0]))) {
		return apperror.Invalid("This password is too easy to guess.").WithField("password")
	}
	return nil
}
