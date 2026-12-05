package authn

import (
	"github.com/gin-gonic/gin"

	"crew-auth/internal/platform/apperror"
	"crew-auth/internal/platform/authctx"
	"crew-auth/internal/platform/response"
)

type Handler struct {
	svc    *Service
	tokens *TokenIssuer
}

func NewHandler(svc *Service, tokens *TokenIssuer) *Handler {
	return &Handler{svc: svc, tokens: tokens}
}

// RegisterPublic wires the unauthenticated endpoints (login, refresh) onto rg.
func (h *Handler) RegisterPublic(rg *gin.RouterGroup) {
	g := rg.Group("/auth")
	g.POST("/login", h.login)
	g.POST("/refresh", h.refresh)
}

// RegisterAuthed wires endpoints that require a valid access token.
func (h *Handler) RegisterAuthed(rg *gin.RouterGroup) {
	g := rg.Group("/auth")
	g.GET("/me", h.me)
	g.POST("/logout", h.logout)
}

type loginRequest struct {
	Identifier string `json:"identifier" binding:"required"` // email or mobile number
	Password   string `json:"password" binding:"required"`
}

func (h *Handler) login(c *gin.Context) {
	var req loginRequest
	if err := response.Bind(c, &req); err != nil {
		response.Fail(c, err)
		return
	}
	clientType := c.GetHeader("X-Client-Source")
	if clientType == "" {
		clientType = "WEB"
	}
	out, err := h.svc.Login(c.Request.Context(), req.Identifier, req.Password, c.GetHeader("X-Device-ID"), clientType, c.ClientIP(), c.Request.UserAgent())
	if err != nil {
		response.Fail(c, err)
		return
	}
	response.OK(c, out)
}

type refreshRequest struct {
	RefreshToken string `json:"refreshToken" binding:"required"`
}

func (h *Handler) refresh(c *gin.Context) {
	var req refreshRequest
	if err := response.Bind(c, &req); err != nil {
		response.Fail(c, err)
		return
	}
	clientType := c.GetHeader("X-Client-Source")
	if clientType == "" {
		clientType = "WEB"
	}
	out, err := h.svc.Refresh(c.Request.Context(), req.RefreshToken, clientType)
	if err != nil {
		response.Fail(c, err)
		return
	}
	response.OK(c, out)
}

func (h *Handler) me(c *gin.Context) {
	claims := authctx.GetClaims(c)
	if claims == nil {
		response.Fail(c, apperror.Unauthorized)
		return
	}
	tenantID, err := authctx.RequireTenantID(c)
	if err != nil {
		response.Fail(c, err)
		return
	}
	u, err := h.svc.Me(c.Request.Context(), tenantID, claims.UserID)
	if err != nil {
		response.Fail(c, err)
		return
	}
	// Permissions aren't carried in the token (see IssueSession) so they're loaded live here.
	_, perms, superAdmin, err := h.svc.loadAccess(c.Request.Context(), claims.UserID)
	if err != nil {
		response.Fail(c, err)
		return
	}
	response.OK(c, gin.H{
		"user":        u,
		"roles":       claims.Roles,
		"permissions": perms,
		"superAdmin":  superAdmin,
	})
}

func (h *Handler) logout(c *gin.Context) {
	claims := authctx.GetClaims(c)
	if claims == nil {
		response.Fail(c, apperror.Unauthorized)
		return
	}
	if err := h.svc.Logout(c.Request.Context(), claims.SessionID); err != nil {
		response.Fail(c, err)
		return
	}
	response.NoContent(c)
}

// Authenticate verifies the bearer access token and attaches claims + identity to the context.
func (h *Handler) Authenticate() gin.HandlerFunc {
	return func(c *gin.Context) {
		authz := c.GetHeader("Authorization")
		const prefix = "Bearer "
		if len(authz) <= len(prefix) || authz[:len(prefix)] != prefix {
			response.Fail(c, apperror.Unauthorized)
			return
		}
		claims, err := h.tokens.Parse(authz[len(prefix):])
		if err != nil {
			response.Fail(c, apperror.Unauthorized)
			return
		}
		authctx.SetClaims(c, claims)
		c.Next()
	}
}

func (h *Handler) JWKS() map[string]any { return h.tokens.JWKS() }
