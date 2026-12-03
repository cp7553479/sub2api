//go:build unit

package handler

import (
	"context"
	"errors"
	"testing"

	infraerrors "github.com/Wei-Shaw/sub2api/internal/pkg/errors"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/stretchr/testify/require"
)

type turnKeyLookup struct {
	service.APIKeyRepository
	err error
}

func (t turnKeyLookup) GetByKey(context.Context, string) (*service.APIKey, error) {
	return nil, t.err
}

// 平台撤销访问（推送把本地用户置为 disabled）后，已建立的 WebSocket 在下一个 turn
// 必须因「平台明确拒绝」而断开，而不是继续沿用建连时的快照。
func TestOpenAIWSTurnEndsWhenPlatformRejectsTheIdentity(t *testing.T) {
	groupID := int64(7)
	conn := &service.APIKey{ID: 11, Key: "sk-test", GroupID: &groupID, Group: &service.Group{ID: 7, Platform: "openai"}}

	for name, err := range map[string]error{
		"access revoked (local user disabled)": service.ErrPlatformDisabled,
		"identity gone":                        service.ErrPlatformIdentity,
		"access revoked by recheck":            service.ErrPlatformRevoked,
		"session invalid":                      service.ErrPlatformToken,
	} {
		t.Run(name, func(t *testing.T) {
			_, got := refreshOpenAIWSTurnBillingAPIKey(context.Background(), turnKeyLookup{err: err}, conn)
			require.ErrorIs(t, got, err, "a platform rejection must surface so the connection is closed")
			require.True(t, isPlatformIdentityRejectedError(got))
		})
	}

	// 暂时性故障（数据库错误、服务不可用）不得断连：沿用建连快照
	for name, err := range map[string]error{
		"db error":   errors.New("connection reset"),
		"dependency": infraerrors.ServiceUnavailable("PLATFORM_UNAVAILABLE", "offline"),
	} {
		t.Run("transient: "+name, func(t *testing.T) {
			key, got := refreshOpenAIWSTurnBillingAPIKey(context.Background(), turnKeyLookup{err: err}, conn)
			require.NoError(t, got)
			require.Same(t, conn, key, "a transient failure keeps using the connection snapshot")
		})
	}
}
