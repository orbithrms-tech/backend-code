package bootstrap

import (
	"github.com/gin-gonic/gin"

	"crew-auth/internal/platform/response"
)

type Handler struct{ svc *Service }

func NewHandler(svc *Service) *Handler { return &Handler{svc: svc} }

// RegisterPublic wires the one unauthenticated, dev-only endpoint: wipe and re-seed the single
// local test company. The caller (cmd/api/main.go) only calls this when cfg.IsDev() is true.
func (h *Handler) RegisterPublic(rg *gin.RouterGroup) {
	rg.POST("/bootstrap", h.bootstrap)
}

func (h *Handler) bootstrap(c *gin.Context) {
	var req Request
	if err := response.Bind(c, &req); err != nil {
		response.Fail(c, err)
		return
	}
	out, err := h.svc.Run(c.Request.Context(), req)
	if err != nil {
		response.Fail(c, err)
		return
	}
	response.Created(c, out)
}
