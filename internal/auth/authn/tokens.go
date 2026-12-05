package authn

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"crew-auth/internal/platform/authctx"
)

// TokenIssuer signs and verifies RS256 access tokens against security.users.user_id.
type TokenIssuer struct {
	key       *rsa.PrivateKey
	kid       string
	issuer    string
	accessTTL time.Duration
}

func NewTokenIssuer(key *rsa.PrivateKey, kid, issuer string, accessTTL time.Duration) *TokenIssuer {
	return &TokenIssuer{key: key, kid: kid, issuer: issuer, accessTTL: accessTTL}
}

// LoadOrCreateKey reads a PEM RSA private key. In development a missing key is generated.
func LoadOrCreateKey(path string, allowCreate bool) (*rsa.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err == nil {
		block, _ := pem.Decode(b)
		if block == nil {
			return nil, fmt.Errorf("no PEM block in %s", path)
		}
		if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
			rk, ok := k.(*rsa.PrivateKey)
			if !ok {
				return nil, errors.New("JWT key must be RSA")
			}
			return rk, nil
		}
		return x509.ParsePKCS1PrivateKey(block.Bytes)
	}
	if !errors.Is(err, os.ErrNotExist) || !allowCreate {
		return nil, fmt.Errorf("read JWT key %s: %w", path, err)
	}
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	slog.Warn("generated a development JWT signing key", "path", path)
	return k, nil
}

func (t *TokenIssuer) Sign(c *authctx.Claims) (string, time.Time, error) {
	now := time.Now().UTC()
	exp := now.Add(t.accessTTL)
	c.Issuer = t.issuer
	c.IssuedAt = jwt.NewNumericDate(now)
	c.NotBefore = jwt.NewNumericDate(now.Add(-30 * time.Second))
	c.ExpiresAt = jwt.NewNumericDate(exp)
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, c)
	tok.Header["kid"] = t.kid
	s, err := tok.SignedString(t.key)
	return s, exp, err
}

func (t *TokenIssuer) Parse(raw string) (*authctx.Claims, error) {
	cl := &authctx.Claims{}
	_, err := jwt.ParseWithClaims(raw, cl,
		func(*jwt.Token) (any, error) { return &t.key.PublicKey, nil },
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithIssuer(t.issuer),
		jwt.WithExpirationRequired(),
	)
	if err != nil {
		return nil, err
	}
	return cl, nil
}

// JWKS publishes the public key so other services can verify tokens.
func (t *TokenIssuer) JWKS() map[string]any {
	pub := t.key.PublicKey
	return map[string]any{"keys": []map[string]any{{
		"kty": "RSA", "use": "sig", "alg": "RS256", "kid": t.kid,
		"n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}}}
}
