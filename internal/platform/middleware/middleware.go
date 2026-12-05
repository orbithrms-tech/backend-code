// Package middleware has the shared request pipeline: request ID, logging, CORS, headers, IP limits.
package middleware

import (
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"crew-auth/internal/platform/apperror"
	"crew-auth/internal/platform/ctxkeys"
	"crew-auth/internal/platform/ratelimit"
)

// RequestContext attaches request ID, client IP, user agent and request source to the context.
func RequestContext() gin.HandlerFunc {
	return func(c *gin.Context) {
		rid := c.GetHeader("X-Request-ID")
		if rid == "" || len(rid) > 64 {
			rid = uuid.NewString()
		}
		src := strings.ToUpper(c.GetHeader("X-Client-Source"))
		switch src {
		case "WEB", "APP", "VISION", "CONNECTOR":
		default:
			src = "WEB"
		}
		ua := c.Request.UserAgent()
		if len(ua) > 255 {
			ua = ua[:255]
		}
		m := ctxkeys.Meta{RequestID: rid, IP: c.ClientIP(), UserAgent: ua, Source: src}
		c.Request = c.Request.WithContext(ctxkeys.WithMeta(c.Request.Context(), m))
		c.Header("X-Request-ID", rid)
		c.Next()
	}
}

func Logger() gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		c.Next()
		slog.Info("http",
			"method", c.Request.Method,
			"path", c.FullPath(),
			"status", c.Writer.Status(),
			"ms", time.Since(start).Milliseconds(),
			"requestId", ctxkeys.MetaFrom(c.Request.Context()).RequestID,
			"ip", c.ClientIP(),
		)
	}
}

func SecurityHeaders() gin.HandlerFunc {
	return func(c *gin.Context) {
		h := c.Writer.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		c.Next()
	}
}

func CORS(origins []string) gin.HandlerFunc {
	allowed := make(map[string]bool, len(origins))
	for _, o := range origins {
		allowed[o] = true
	}
	return func(c *gin.Context) {
		origin := c.GetHeader("Origin")
		if origin != "" && allowed[origin] {
			h := c.Writer.Header()
			h.Set("Access-Control-Allow-Origin", origin)
			h.Set("Vary", "Origin")
			h.Set("Access-Control-Allow-Credentials", "true")
			h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Tenant-ID, X-Request-ID, X-Client-Source, X-Device-ID")
			h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			h.Set("Access-Control-Expose-Headers", "X-Request-ID")
			h.Set("Access-Control-Max-Age", "600")
		}
		if c.Request.Method == http.MethodOptions {
			c.AbortWithStatus(http.StatusNoContent)
			return
		}
		c.Next()
	}
}

// RateLimitIP limits requests per client IP. It fails open if Redis is unreachable; per-target
// auth limits (OTP, password attempts) should fail closed inside the auth service itself.
func RateLimitIP(rdb *redis.Client, name string, limit int, window time.Duration) gin.HandlerFunc {
	return func(c *gin.Context) {
		if rdb == nil {
			c.Next()
			return
		}
		ok, err := ratelimit.Allow(c.Request.Context(), rdb, "rl:ip:"+name+":"+c.ClientIP(), limit, window)
		if err != nil {
			slog.Warn("ip rate limiter unavailable", "err", err.Error())
			c.Next()
			return
		}
		if !ok {
			c.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{"error": apperror.RateLimited})
			return
		}
		c.Next()
	}
}
