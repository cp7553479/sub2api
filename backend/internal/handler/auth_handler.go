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

// 登录与会话入口（SPEC §9）：OIDC 是唯一登录方式，sub2api 签发并校验自己的会话。
type AuthHandler struct {
	cfg         *config.Config
	settingSvc  *service.SettingService
	userService *service.UserService
	auth        *service.SupabaseAuthService
	oidc        *service.OIDCAuthService
	sessions    *service.LocalSessionService
	handover    service.OIDCHandoverStore
}

func NewAuthHandler(
	cfg *config.Config,
	settings *service.SettingService,
	users *service.UserService,
	auth *service.SupabaseAuthService,
	oidc *service.OIDCAuthService,
	sessions *service.LocalSessionService,
	handover service.OIDCHandoverStore,
) *AuthHandler {
	return &AuthHandler{cfg: cfg, settingSvc: settings, userService: users, auth: auth, oidc: oidc, sessions: sessions, handover: handover}
}

func (h *AuthHandler) frontendBase() string {
	return h.cfg.Server.FrontendURL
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
	if err != nil || session == nil {
		c.Redirect(http.StatusFound, h.frontendBase()+"/login?error=oidc_failed")
		return
	}
	payload, err := json.Marshal(oidcSessionHandover{AccessToken: session.AccessToken, RefreshToken: session.RefreshToken, ExpiresIn: session.ExpiresIn})
	if err != nil || h.handover.Put(c.Request.Context(), handoverCode, string(payload)) != nil {
		// 交付失败：撤销刚建立的会话，不留无主的登录态
		_ = h.sessions.Logout(c.Request.Context(), session.AccessToken)
		c.Redirect(http.StatusFound, h.frontendBase()+"/login?error=oidc_failed")
		return
	}
	c.Redirect(http.StatusFound, h.frontendBase()+"/auth/oidc/callback?code="+handoverCode)
}

// OIDCComplete 前端用一次性中间码换取会话与业务用户。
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
	// 与会话中间件同一 resolver：校验本地 access token 并按平台快照复核权限。
	// 未通过准入时撤销刚建立的会话，再把原因返回给前端。
	user, _, err := h.auth.ResolveUser(c.Request.Context(), session.AccessToken)
	if err != nil {
		_ = h.sessions.Logout(c.Request.Context(), session.AccessToken)
		response.ErrorFrom(c, err)
		return
	}
	response.Success(c, gin.H{
		"access_token": session.AccessToken, "refresh_token": session.RefreshToken,
		"expires_in": session.ExpiresIn, "user": userProfileOf(user, h.cfg.RunMode),
	})
}

// Refresh 用 refresh token 换新会话（同 family 轮换）。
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
	if err := h.sessions.Logout(c.Request.Context(), middleware.BearerToken(c.GetHeader("Authorization"))); err != nil {
		response.ErrorFrom(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

// GetCurrentUser 返回当前会话的业务用户；角色与邮箱取平台当前快照。
// GET /api/v1/auth/me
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
	response.Success(c, userProfileOf(profile, h.cfg.RunMode))
}

// userProfileOf 与 /auth/me 使用同一响应形状。
func userProfileOf(user *service.User, runMode string) userProfileResponse {
	return userProfileResponse{User: *dto.UserFromService(user), AvatarURL: user.AvatarURL, RunMode: runMode}
}

type oidcSessionHandover struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int    `json:"expires_in"`
}
