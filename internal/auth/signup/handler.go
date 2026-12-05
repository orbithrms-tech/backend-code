package signup

import (
	"github.com/gin-gonic/gin"

	"crew-auth/internal/platform/response"
)

type Handler struct{ svc *Service }

func NewHandler(svc *Service) *Handler { return &Handler{svc: svc} }

// RegisterPublic wires the one unauthenticated endpoint: creating a brand new company.
func (h *Handler) RegisterPublic(rg *gin.RouterGroup) {
	rg.POST("/signup", h.signup)
}

func (h *Handler) signup(c *gin.Context) {
	var req Request
	if err := response.Bind(c, &req); err != nil {
		response.Fail(c, err)
		return
	}
	out, err := h.svc.Signup(c.Request.Context(), req)
	if err != nil {
		response.Fail(c, err)
		return
	}
	response.Created(c, out)
}
