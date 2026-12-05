package employeeaccount

import (
	"github.com/gin-gonic/gin"

	"crew-auth/internal/platform/apperror"
	"crew-auth/internal/platform/authctx"
	"crew-auth/internal/platform/rbac"
	"crew-auth/internal/platform/response"
)

type Handler struct{ svc *Service }

func NewHandler(svc *Service) *Handler { return &Handler{svc: svc} }

// RegisterAuthed wires the one composite endpoint: add an employee and, optionally, their login
// and role in a single call. Gated by the same permission as the plain generated employees CRUD.
func (h *Handler) RegisterAuthed(rg *gin.RouterGroup) {
	g := rg.Group("/workforce/employees", rbac.Require("workforce.employees.manage"))
	g.POST("/with-login", h.create)
}

func (h *Handler) create(c *gin.Context) {
	tenantID, err := authctx.RequireTenantID(c)
	if err != nil {
		response.Fail(c, err)
		return
	}
	claims := authctx.GetClaims(c)
	if claims == nil || claims.CompanyID == nil {
		response.Fail(c, apperror.Forbidden)
		return
	}
	var req Request
	if err := response.Bind(c, &req); err != nil {
		response.Fail(c, err)
		return
	}
	out, err := h.svc.Create(c.Request.Context(), tenantID, *claims.CompanyID, req)
	if err != nil {
		response.Fail(c, err)
		return
	}
	response.Created(c, out)
}
