package routes

import (
	"github.com/Wei-Shaw/sub2api/internal/handler"
	"github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
)

// RegisterAuthRoutes 登录入口 = OIDC（平台是唯一身份提供方）+ 本地会话。
func RegisterAuthRoutes(v1 *gin.RouterGroup, h *handler.Handlers, jwtAuth middleware.JWTAuthMiddleware, settings *service.SettingService, limiter *middleware.PanelRateLimiter) {
	v1.GET("/auth/oauth/wechat/payment/start", h.Auth.WeChatPaymentOAuthStart)
	v1.GET("/auth/oauth/wechat/payment/callback", h.Auth.WeChatPaymentOAuthCallback)
	public := v1.Group("/settings", limiter.PublicIP())
	public.GET("/public", h.Setting.GetPublicSettings)
	public.GET("/email-unsubscribe", h.Setting.UnsubscribeNotificationEmail)

	// 登录与会话（公开；限流）
	auth := v1.Group("/auth", limiter.PublicIP())
	auth.GET("/oidc/start", h.Auth.OIDCStart)
	auth.GET("/oidc/callback", h.Auth.OIDCCallback)
	auth.POST("/oidc/complete", h.Auth.OIDCComplete)
	auth.POST("/refresh", h.Auth.Refresh)

	authenticated := v1.Group("", gin.HandlerFunc(jwtAuth), middleware.BackendModeUserGuard(settings), limiter.Global())
	authenticated.GET("/auth/me", h.Auth.GetCurrentUser)
	authenticated.POST("/auth/logout", h.Auth.Logout)

	// 平台 → sub2api 内部端点（服务密钥鉴权；仅 Docker 网络可达）
	platform := v1.Group("/internal")
	platform.POST("/permissions", h.Platform.ApplyPermissions)
	platform.POST("/credits/apply", h.Platform.ApplyCredit)
}
