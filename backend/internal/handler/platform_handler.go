package handler

import (
	"crypto/subtle"
	"net/http"
	"strings"

	"github.com/Wei-Shaw/sub2api/internal/pkg/response"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// 平台 → sub2api 内部端点（SPEC §9）。仅 Docker 网络可达；Bearer PLATFORM_SERVICE_KEY（timing-safe）。
type PlatformHandler struct {
	platform   service.PlatformIdentityRepository
	sessions   service.RefreshTokenStore
	credits    *service.CreditTransferService
	serviceKey string
}

func NewPlatformHandler(
	platform service.PlatformIdentityRepository,
	sessions service.RefreshTokenStore,
	credits *service.CreditTransferService,
	serviceKey string,
) *PlatformHandler {
	return &PlatformHandler{platform: platform, sessions: sessions, credits: credits, serviceKey: serviceKey}
}

// authorize 比较 Bearer 与服务密钥；长度不同直接拒绝，避免长度泄漏。
func (h *PlatformHandler) authorize(c *gin.Context) bool {
	parts := strings.Fields(c.GetHeader("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || h.serviceKey == "" || len(parts[1]) != len(h.serviceKey) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(parts[1]), []byte(h.serviceKey)) == 1
}

func (h *PlatformHandler) reject(c *gin.Context) {
	c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"code": "UNAUTHORIZED", "message": "invalid or missing service credential"})
}

// ApplyPermissions 接收平台权限快照：以平台为准覆盖 role/status，并失效该用户的会话与 key 缓存。
// POST /api/v1/internal/permissions
func (h *PlatformHandler) ApplyPermissions(c *gin.Context) {
	if !h.authorize(c) {
		h.reject(c)
		return
	}
	var req struct {
		SupabaseUserID string `json:"supabase_user_id"`
		Permissions    struct {
			Access bool `json:"access"`
			Admin  bool `json:"admin"`
		} `json:"permissions"`
		Version string `json:"version"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "Invalid request")
		return
	}
	uid, err := uuid.Parse(req.SupabaseUserID)
	if err != nil {
		response.BadRequest(c, "supabase_user_id must be a UUID")
		return
	}
	identity, err := h.platform.StoreSnapshot(c.Request.Context(), uid, &service.PermissionSnapshot{
		Access: req.Permissions.Access, Admin: req.Permissions.Admin, Version: req.Version,
	})
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	if !req.Permissions.Access {
		// 平台撤销访问：本地会话立即失效
		_ = h.sessions.RevokeUser(c.Request.Context(), identity.BusinessID)
	}
	c.Status(http.StatusNoContent)
}

// ApplyCredit 接收平台积分兑换入账：以 transfer_id 幂等；用户不满足条件 → 4xx 让平台退回。
// POST /api/v1/internal/credits/apply
func (h *PlatformHandler) ApplyCredit(c *gin.Context) {
	if !h.authorize(c) {
		h.reject(c)
		return
	}
	var req struct {
		TransferID     string  `json:"transfer_id"`
		SupabaseUserID string  `json:"supabase_user_id"`
		Amount         float64 `json:"amount"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "Invalid request")
		return
	}
	transferID, err := uuid.Parse(req.TransferID)
	if err != nil {
		response.BadRequest(c, "transfer_id must be a UUID")
		return
	}
	uid, err := uuid.Parse(req.SupabaseUserID)
	if err != nil {
		response.BadRequest(c, "supabase_user_id must be a UUID")
		return
	}
	if req.Amount <= 0 || req.Amount > 1e9 {
		response.BadRequest(c, "amount must be positive")
		return
	}
	if err := h.credits.Apply(c.Request.Context(), transferID, uid, req.Amount); err != nil {
		response.ErrorFrom(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}
