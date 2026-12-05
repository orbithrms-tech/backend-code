// Package router wires the full HTTP surface: platform middleware, auth, then every generated
// domain module, one Postgres schema per route group (see internal/<module>/module.go).
package router

import (
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"crew-auth/internal/analytics"
	"crew-auth/internal/approval"
	"crew-auth/internal/assets"
	"crew-auth/internal/attendance"
	"crew-auth/internal/auth"
	"crew-auth/internal/auth/authn"
	"crew-auth/internal/auth/bootstrap"
	"crew-auth/internal/chatbot"
	"crew-auth/internal/contractor"
	"crew-auth/internal/crm"
	"crew-auth/internal/integration"
	"crew-auth/internal/kiosk"
	"crew-auth/internal/ops"
	"crew-auth/internal/payroll"
	"crew-auth/internal/platform/config"
	"crew-auth/internal/platform/middleware"
	"crew-auth/internal/productivity"
	"crew-auth/internal/recruit"
	"crew-auth/internal/workforce"
	"crew-auth/internal/workforce/employeeaccount"
)

type Deps struct {
	Config              *config.Config
	DB                  *pgxpool.Pool
	Redis               *redis.Client
	AuthHTTP            *authn.Handler
	BootstrapHTTP       *bootstrap.Handler
	EmployeeAccountHTTP *employeeaccount.Handler
}

func New(d Deps) (*gin.Engine, error) {
	if !d.Config.IsDev() {
		gin.SetMode(gin.ReleaseMode)
	}
	r := gin.New()
	if err := r.SetTrustedProxies(d.Config.TrustedProxies); err != nil {
		return nil, err
	}
	r.Use(gin.Recovery(), middleware.RequestContext(), middleware.Logger(), middleware.SecurityHeaders(), middleware.CORS(d.Config.CORSOrigins))

	r.GET("/healthz", func(c *gin.Context) { c.JSON(http.StatusOK, gin.H{"ok": true}) })
	r.GET("/.well-known/jwks.json", func(c *gin.Context) { c.JSON(http.StatusOK, d.AuthHTTP.JWKS()) })

	api := r.Group("/api/v1")

	// Unauthenticated: login, refresh. Limited per IP on top of any per-identifier limits inside
	// the service layer. There is no self-serve signup: a tenant/company is created by Sales via
	// the CRM in production; /bootstrap is its local-testing stand-in and only exists in dev.
	public := api.Group("", middleware.RateLimitIP(d.Redis, "auth", 60, time.Minute))
	d.AuthHTTP.RegisterPublic(public)
	if d.Config.IsDev() && d.BootstrapHTTP != nil {
		d.BootstrapHTTP.RegisterPublic(public)
	}

	// Everything else requires a valid access token.
	secured := api.Group("", d.AuthHTTP.Authenticate())
	d.AuthHTTP.RegisterAuthed(secured)
	d.EmployeeAccountHTTP.RegisterAuthed(secured)

	// Generated CRUD for all 457 tables, one schema-named route group per module.
	auth.Register(secured, d.DB)
	workforce.Register(secured, d.DB)
	attendance.Register(secured, d.DB)
	payroll.Register(secured, d.DB)
	productivity.Register(secured, d.DB)
	approval.Register(secured, d.DB)
	assets.Register(secured, d.DB)
	crm.Register(secured, d.DB)
	recruit.Register(secured, d.DB)
	contractor.Register(secured, d.DB)
	kiosk.Register(secured, d.DB)
	chatbot.Register(secured, d.DB)
	analytics.Register(secured, d.DB)
	integration.Register(secured, d.DB)
	ops.Register(secured, d.DB)

	return r, nil
}
