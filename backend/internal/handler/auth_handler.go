package handler

import (
	"encoding/json"
	"net/http"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/handler/dto"
	"github.com/Wei-Shaw/sub2api/internal/pkg/response"
	"github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
)

type AuthHandler struct {
	cfg         *config.Config
	settingSvc  *service.SettingService
	userService *service.UserService
	oidc        *service.OIDCAuthService
	sessions    *service.LocalSessionService
	handover    service.OIDCHandoverStore
}

func NewAuthHandler(
	cfg *config.Config,
	settings *service.SettingService,
	users *service.UserService,
	oidc *service.OIDCAuthService,
	sessions *service.LocalSessionService,
	handover service.OIDCHandoverStore,
) *AuthHandler {
	return &AuthHandler{cfg: cfg, settingSvc: settings, userService: users, oidc: oidc, sessions: sessions, handover: handover}
}

// OIDCStart 返回平台授权地址；浏览器随后跳转。
// GET /api/v1/auth/oidc/start
func (h *AuthHandler) OIDCStart(c *gin.Context) {
	target, err := h.oidc.Begin(c.Request.Context())
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	response.Success(c, gin.H{"authorize_url": target})
}

type oidcSessionHandover struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int    `json:"expires_in"`
}

func (h *AuthHandler) frontendBase() string {
	return h.cfg.Server.FrontendURL
}

// OIDCCallback 平台回调：换会话 → 签发一次性中间码 → 302 到前端。
// GET /api/v1/auth/oidc/callback?code&state
func (h *AuthHandler) OIDCCallback(c *gin.Context) {
	code, state := c.Query("code"), c.Query("state")
	if c.Query("error") != "" || code == "" {
		c.Redirect(http.StatusFound, h.frontendBase()+"/login?error=oidc_denied")
		return
	}
	session, err := h.oidc.Complete(c.Request.Context(), code, state)
	if err != nil {
		c.Redirect(http.StatusFound, h.frontendBase()+"/login?error=oidc_failed")
		return
	}
	handoverCode, err := service.NewHandoverCode()
	if err != nil {
		c.Redirect(http.StatusFound, h.frontendBase()+"/login?error=oidc_failed")
		return
	}
	payload, _ := json.Marshal(oidcSessionHandover{AccessToken: session.AccessToken, RefreshToken: session.RefreshToken, ExpiresIn: session.ExpiresIn})
	if err := h.handover.Put(c.Request.Context(), handoverCode, string(payload)); err != nil {
		c.Redirect(http.StatusFound, h.frontendBase()+"/login?error=oidc_failed")
		return
	}
	c.Redirect(http.StatusFound, h.frontendBase()+"/auth/oidc/callback?code="+handoverCode)
}

// OIDCComplete 前端用一次性中间码换取会话。
// POST /api/v1/auth/oidc/complete
func (h *AuthHandler) OIDCComplete(c *gin.Context) {
	var req struct {
		Code string `json:"code" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Unauthorized(c, "Invalid handover code")
		return
	}
	raw, err := h.handover.Take(c.Request.Context(), req.Code)
	if err != nil {
		response.Unauthorized(c, "Invalid or expired handover code")
		return
	}
	var session oidcSessionHandover
	if json.Unmarshal([]byte(raw), &session) != nil {
		response.Unauthorized(c, "Invalid or expired handover code")
		return
	}
	response.Success(c, gin.H{
		"access_token": session.AccessToken, "refresh_token": session.RefreshToken,
		"expires_in": session.ExpiresIn,
	})
}

// Refresh 用 refresh token 换新会话。
// POST /api/v1/auth/refresh
func (h *AuthHandler) Refresh(c *gin.Context) {
	var req struct {
		RefreshToken string `json:"refresh_token" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Unauthorized(c, "Refresh token is required")
		return
	}
	session, err := h.sessions.Refresh(c.Request.Context(), req.RefreshToken)
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	response.Success(c, gin.H{
		"access_token": session.AccessToken, "refresh_token": session.RefreshToken, "expires_in": session.ExpiresIn,
	})
}

// Logout 撤销当前会话 family。
// POST /api/v1/auth/logout
func (h *AuthHandler) Logout(c *gin.Context) {
	token := middleware.BearerToken(c.GetHeader("Authorization"))
	if err := h.sessions.Logout(c.Request.Context(), token); err != nil {
		response.ErrorFrom(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func (h *AuthHandler) GetCurrentUser(c *gin.Context) {
	user, ok := middleware.GetAuthenticatedUser(c)
	if !ok {
		response.Unauthorized(c, "User not authenticated")
		return
	}
	profile, err := h.userService.GetByID(c.Request.Context(), user.ID)
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	profile.Role = user.Role
	profile.Email = user.Email
	response.Success(c, struct {
		userProfileResponse
		RunMode string `json:"run_mode"`
	}{userProfileResponse{User: *dto.UserFromService(profile), AvatarURL: profile.AvatarURL}, h.cfg.RunMode})
}
