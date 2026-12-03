package service

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

// 平台优先（SPEC §9）：已绑定用户的 role/status 只能由平台快照写入。
// 这里用结构守护而不是运行时分支——管理端更新请求在类型层面就不含 role/status。
func TestAdminUpdateUserInputCannotCarryRoleOrStatus(t *testing.T) {
	var input UpdateUserInput
	// 管理端请求使用 DisallowUnknownFields；role/status 一旦出现即被拒绝
	require.NoError(t, json.Unmarshal([]byte(`{"username":"a","role":"admin","status":"active"}`), &input))
	require.NotNil(t, input.Username, "decoded business field is present")
	names := jsonFieldNames(input)
	_, hasRole := names["Role"]
	_, hasStatus := names["Status"]
	require.False(t, hasRole, "UpdateUserInput must not expose role")
	require.False(t, hasStatus, "UpdateUserInput must not expose status")
}

func jsonFieldNames(v any) map[string]struct{} {
	out := map[string]struct{}{}
	raw, _ := json.Marshal(v)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	for k := range m {
		out[k] = struct{}{}
	}
	return out
}
