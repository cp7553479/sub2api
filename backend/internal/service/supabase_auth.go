package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	infraerrors "github.com/Wei-Shaw/sub2api/internal/pkg/errors"
	"github.com/google/uuid"
)

// 平台对接（SPEC §9）：平台只提供 OIDC 身份、权限快照与积分兑换入账。
// sub2api 自己签发会话、自己计费；已绑定用户的 role/status 以平台下发的快照为准。

var (
	ErrPlatformToken    = infraerrors.Unauthorized("INVALID_TOKEN", "Session is invalid or expired")
	ErrPlatformIdentity = infraerrors.Unauthorized("USER_NOT_FOUND", "User does not exist")
	ErrPlatformDisabled = infraerrors.Forbidden("USER_DISABLED", "Account is disabled")
	ErrPlatformRevoked  = infraerrors.Unauthorized("ACCESS_REVOKED", "Platform access was revoked")
)

type SupabaseIdentity struct {
	UserID  uuid.UUID
	Email   string
	Status  string
	IsAdmin bool
	// BusinessID is the local bigint user this platform identity is bound to.
	BusinessID int64
	// SnapshotAt is when the platform last confirmed Access/IsAdmin (nil = never confirmed).
	SnapshotAt *time.Time
	// SessionID is the local session family carried by the access token (audit only).
	SessionID string
}

// PlatformIdentityRepository reads the locally stored, platform-synced identity of a bound user.
type PlatformIdentityRepository interface {
	GetUser(context.Context, uuid.UUID) (*SupabaseIdentity, error)
	RequireBusinessUser(context.Context, int64) (*SupabaseIdentity, error)
	StoreSnapshot(context.Context, uuid.UUID, *PermissionSnapshot) (*SupabaseIdentity, error)
	FirstAdminEmail(context.Context) (string, error)
}

// PermissionSnapshot is what the platform pushes and what sub2api re-checks.
type PermissionSnapshot struct {
	Access  bool   `json:"access"`
	Admin   bool   `json:"admin"`
	Version string `json:"version"`
}

type SupabaseAuthService struct {
	cfg          config.SupabaseConfig
	platform     PlatformIdentityRepository
	sessions     *LocalSessionService
	refresher    *SnapshotRefresher
	nowFn        func() time.Time
	refreshAfter time.Duration
}

func NewSupabaseAuthService(cfg *config.Config, platform PlatformIdentityRepository, sessions *LocalSessionService) (*SupabaseAuthService, error) {
	if err := cfg.Supabase.Validate(); err != nil {
		return nil, err
	}
	if sessions == nil {
		return nil, fmt.Errorf("local session service is required")
	}
	return &SupabaseAuthService{
		cfg: cfg.Supabase, platform: platform, sessions: sessions,
		refresher:    newSnapshotRefresher(cfg, platform),
		nowFn:        time.Now,
		refreshAfter: time.Duration(cfg.Supabase.PermissionSnapshotTTLSeconds) * time.Second,
	}, nil
}

// ResolveUser 用本地 access token 解析业务用户，并在快照过期时向平台复核权限。
func (s *SupabaseAuthService) ResolveUser(ctx context.Context, accessToken string) (*User, *SupabaseIdentity, error) {
	userID, familyID, err := s.sessions.Verify(accessToken)
	if err != nil {
		return nil, nil, ErrPlatformToken
	}
	user, identity, err := s.authorize(ctx, userID)
	if err != nil {
		return nil, nil, err
	}
	identity.SessionID = familyID
	return user, identity, nil
}

// authorize is the single decision point shared by browser sessions and API keys.
// The locally stored snapshot is authoritative until it ages out; then the platform is asked.
func (s *SupabaseAuthService) authorize(ctx context.Context, userID int64) (*User, *SupabaseIdentity, error) {
	identity, err := s.platform.RequireBusinessUser(ctx, userID)
	if err != nil {
		return nil, nil, err
	}
	wasActive := identity.Status == StatusActive
	resolved, err := s.recheck(ctx, identity)
	if err != nil {
		return nil, nil, err
	}
	if resolved.Status != StatusActive {
		// 区分「本来就停用」与「平台刚刚在复核中撤销」
		if wasActive {
			return nil, nil, ErrPlatformRevoked
		}
		return nil, nil, ErrPlatformDisabled
	}
	return s.bind(resolved), resolved, nil
}

func (s *SupabaseAuthService) bind(identity *SupabaseIdentity) *User {
	role := RoleUser
	if identity.IsAdmin {
		role = RoleAdmin
	}
	return &User{ID: identity.BusinessID, SupabaseUserID: identity.UserID.String(), Email: identity.Email, Role: role, Status: identity.Status}
}

// recheck asks the platform for the current snapshot once the stored one is older than the TTL.
// Platform says "no access" → the local row is updated and the caller is rejected.
// Platform unreachable → the last snapshot stays in force (logged), never a silent grant for unknown users.
// recheck returns the identity to authorize this request with.
// A snapshot the platform never confirmed is never enough (ErrPlatformRevoked).
func (s *SupabaseAuthService) recheck(ctx context.Context, identity *SupabaseIdentity) (*SupabaseIdentity, error) {
	if identity.SnapshotAt == nil {
		return nil, ErrPlatformRevoked
	}
	if s.refreshAfter <= 0 || s.now().Sub(*identity.SnapshotAt) < s.refreshAfter {
		return identity, nil
	}
	snapshot, err := s.refresher.Fetch(ctx, identity.UserID)
	if err != nil {
		if errors.Is(err, errPlatformUnreachable) {
			return identity, nil
		}
		return nil, err
	}
	return s.platform.StoreSnapshot(ctx, identity.UserID, snapshot)
}

var errPlatformUnreachable = errors.New("platform unreachable")

// SnapshotRefresher 向平台取某用户的当前权限快照并落地。
// - Fetch：平台明确答复（含「无权限」）→ 快照；4xx → ErrPlatformToken（配置类错误）；网络/5xx/畸形响应 → 服务不可用。
// - Apply：Fetch 成功后交给仓储落地；平台暂不可用时原样返回该错误，绝不把取不到快照当成无权限。
type SnapshotRefresher struct {
	cfg      config.SupabaseConfig
	platform PlatformIdentityRepository
	client   *http.Client
}

func newSnapshotRefresher(cfg *config.Config, platform PlatformIdentityRepository) *SnapshotRefresher {
	return &SnapshotRefresher{
		cfg: cfg.Supabase, platform: platform,
		client: &http.Client{Timeout: time.Duration(cfg.Supabase.HTTPTimeoutSeconds) * time.Second},
	}
}

func (r *SnapshotRefresher) Fetch(ctx context.Context, uid uuid.UUID) (*PermissionSnapshot, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/platform/permissions/sub2api/%s", r.cfg.PlatformAPIURL, uid), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+r.cfg.PlatformServiceKey)
	res, err := r.client.Do(req)
	if err != nil {
		return nil, errPlatformUnreachable
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode == http.StatusOK:
	case res.StatusCode >= 400 && res.StatusCode < 500:
		return nil, ErrPlatformToken
	default:
		return nil, errPlatformUnreachable
	}
	// 平台响应 = {permissions:{access,admin}, version}（SPEC §5 /platform/permissions）。
	// 无角色时 permissions 为空集，即全 false。结构不符一律视为暂不可用，绝不能把解析失败当成「无权限」。
	var reply struct {
		Permissions struct {
			Access bool `json:"access"`
			Admin  bool `json:"admin"`
		} `json:"permissions"`
		Version string `json:"version"`
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<16))
	if err != nil || !json.Valid(body) || json.Unmarshal(body, &reply) != nil {
		return nil, errPlatformUnreachable
	}
	return &PermissionSnapshot{Access: reply.Permissions.Access, Admin: reply.Permissions.Admin, Version: reply.Version}, nil
}

func (r *SnapshotRefresher) Apply(ctx context.Context, uid uuid.UUID) (*SupabaseIdentity, error) {
	snapshot, err := r.Fetch(ctx, uid)
	if err != nil {
		if errors.Is(err, errPlatformUnreachable) {
			return nil, infraerrors.ServiceUnavailable("PLATFORM_UNAVAILABLE", "Cannot reach the platform permission service").WithCause(err)
		}
		return nil, err
	}
	return r.platform.StoreSnapshot(ctx, uid, snapshot)
}

func (s *SupabaseAuthService) now() time.Time {
	if s.nowFn != nil {
		return s.nowFn()
	}
	return time.Now()
}
