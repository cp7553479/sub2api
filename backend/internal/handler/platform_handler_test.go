//go:build unit

package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

type handlerPlatformState struct {
	service.PlatformIdentityRepository
	stored  []service.PermissionSnapshot
	revoked []int64
}

func (p *handlerPlatformState) StoreSnapshot(_ context.Context, _ uuid.UUID, s *service.PermissionSnapshot) (*service.SupabaseIdentity, error) {
	p.stored = append(p.stored, *s)
	return &service.SupabaseIdentity{BusinessID: 42, Status: service.StatusActive}, nil
}

type handlerRefreshStore struct {
	service.RefreshTokenStore
	revoked []int64
}

func (s *handlerRefreshStore) RevokeUser(_ context.Context, userID int64) error {
	s.revoked = append(s.revoked, userID)
	return nil
}

const testServiceKey = "service-key-0123456789abcdef0123456789"

func newPlatformHandlerRouter(state *handlerPlatformState, sessions *handlerRefreshStore) *gin.Engine {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	h := NewPlatformHandler(state, sessions, nil, testServiceKey)
	router.POST("/internal/permissions", h.ApplyPermissions)
	return router
}

func post(router *gin.Engine, authorization, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/internal/permissions", strings.NewReader(body))
	if authorization != "" {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", authorization)
	}
	res := httptest.NewRecorder()
	router.ServeHTTP(res, req)
	return res
}

// 平台 → sub2api 的内部端点只接受正确的服务密钥；密钥错误时不得写入任何权限。
func TestPlatformInternalEndpointRequiresTheServiceKey(t *testing.T) {
	state := &handlerPlatformState{}
	sessions := &handlerRefreshStore{}
	router := newPlatformHandlerRouter(state, sessions)
	body := `{"supabase_user_id":"68c2fd76-2524-45c3-b7d3-7e24a9144357","permissions":{"access":true,"admin":true},"version":"1"}`
	for _, authorization := range []string{"", "Bearer ", "Bearer wrong-key", "Basic " + testServiceKey, "Bearer " + testServiceKey + "x"} {
		require.Equal(t, http.StatusUnauthorized, post(router, authorization, body).Code, "authorization="+authorization)
	}
	require.Empty(t, state.stored, "a rejected request must never change permissions")
}

// 会话撤销由 StoreSnapshot 负责；handler 只落地快照并以 204 确认。
func TestPlatformInternalEndpointAppliesSnapshots(t *testing.T) {
	state := &handlerPlatformState{}
	sessions := &handlerRefreshStore{}
	router := newPlatformHandlerRouter(state, sessions)

	require.Equal(t, http.StatusNoContent, post(router, "Bearer "+testServiceKey,
		`{"supabase_user_id":"68c2fd76-2524-45c3-b7d3-7e24a9144357","permissions":{"access":true,"admin":true},"version":"1"}`).Code)
	require.Equal(t, http.StatusNoContent, post(router, "Bearer "+testServiceKey,
		`{"supabase_user_id":"68c2fd76-2524-45c3-b7d3-7e24a9144357","permissions":{"access":false,"admin":false},"version":"2"}`).Code)
	require.Equal(t, []service.PermissionSnapshot{
		{Access: true, Admin: true, Version: "1"},
		{Access: false, Admin: false, Version: "2"},
	}, state.stored, "every valid snapshot reaches the repository exactly as received")
	require.Empty(t, sessions.revoked, "the handler never revokes sessions itself; StoreSnapshot does")
}

func TestPlatformInternalEndpointRejectsMalformedBodies(t *testing.T) {
	state := &handlerPlatformState{}
	router := newPlatformHandlerRouter(state, &handlerRefreshStore{})
	for _, body := range []string{`{}`, `{"supabase_user_id":"not-a-uuid","permissions":{"access":true}}`, "not json"} {
		require.Equal(t, http.StatusBadRequest, post(router, "Bearer "+testServiceKey, body).Code, body)
	}
	require.Empty(t, state.stored)
}
