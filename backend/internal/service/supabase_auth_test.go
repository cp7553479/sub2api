package service

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	infraerrors "github.com/Wei-Shaw/sub2api/internal/pkg/errors"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// ===== 测试替身 =====

// memoryRefreshStore 是 RefreshTokenStore 的内存实现。
type memoryRefreshStore struct {
	mu     sync.Mutex
	rows   map[string]RefreshTokenRow
	nextID int
}

func newMemoryRefreshStore() *memoryRefreshStore {
	return &memoryRefreshStore{rows: map[string]RefreshTokenRow{}}
}

func (s *memoryRefreshStore) Create(_ context.Context, row RefreshTokenRow) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.rows[row.TokenHash]; exists {
		return nil
	}
	s.rows[row.TokenHash] = row
	return nil
}

func (s *memoryRefreshStore) Consume(_ context.Context, tokenHash string, now time.Time) (*RefreshTokenRow, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	row, ok := s.rows[tokenHash]
	if !ok || row.ExpiresAt.Before(now) {
		return nil, ErrSessionInvalid
	}
	delete(s.rows, tokenHash)
	return &row, nil
}

func (s *memoryRefreshStore) RevokeFamily(_ context.Context, userID int64, familyID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, row := range s.rows {
		if row.FamilyID == familyID && (userID == 0 || row.UserID == userID) {
			delete(s.rows, k)
		}
	}
	return nil
}

func (s *memoryRefreshStore) RevokeUser(_ context.Context, userID int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, row := range s.rows {
		if row.UserID == userID {
			delete(s.rows, k)
		}
	}
	return nil
}

func (s *memoryRefreshStore) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.rows)
}

// memoryUsers 只提供会话需要的 GetByID。
type memoryUsers struct {
	UserRepository
	user *User
	err  error
}

func (u *memoryUsers) GetByID(context.Context, int64) (*User, error) { return u.user, u.err }

// snapshotPlatform 以内存状态实现平台身份仓储，并记录复核写入。
type snapshotPlatform struct {
	platformTestRepository
	mu       sync.Mutex
	identity SupabaseIdentity
	err      error
	stored   []PermissionSnapshot
	revoked  []int64
	keyReads int
	snapErr  error
	// platformEmail = 平台只读桥报告的邮箱；provisioned = 已因授予 access 而开通的用户
	platformEmail string
	provisioned   bool
}

func (p *snapshotPlatform) RequireBusinessUser(context.Context, int64) (*SupabaseIdentity, error) {
	p.keyReads++
	if p.err != nil {
		return nil, p.err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	id := p.identity
	if id.Status != StatusActive {
		return nil, ErrPlatformDisabled
	}
	return &id, nil
}

// GetUser 与真实仓储一致：只按请求的平台 UUID 返回，查不到即视为身份不存在。
func (p *snapshotPlatform) GetUser(_ context.Context, uid uuid.UUID) (*SupabaseIdentity, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.err != nil || uid != p.identity.UserID {
		return nil, ErrPlatformIdentity
	}
	id := p.identity
	return &id, nil
}

func (p *snapshotPlatform) StoreSnapshot(_ context.Context, uid uuid.UUID, snap *PermissionSnapshot) (*SupabaseIdentity, error) {
	if p.snapErr != nil {
		return nil, p.snapErr
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if uid != p.identity.UserID {
		return nil, ErrPlatformIdentity // 与真实仓储一致：平台不存在/未激活的身份不会被开通
	}
	p.stored = append(p.stored, *snap)
	p.identity.IsAdmin = snap.Admin
	if snap.Access {
		// 与真实仓储一致：授予 access 时开通（或恢复）用户并带入平台当前邮箱
		p.identity.Status = StatusActive
		p.identity.Email = p.platformEmail
	} else {
		p.identity.Status = StatusDisabled
		if p.provisioned {
			p.revoked = append(p.revoked, p.identity.BusinessID)
		}
	}
	now := time.Now()
	p.identity.SnapshotAt = &now
	p.provisioned = true
	id := p.identity
	return &id, nil
}

func (p *snapshotPlatform) snapshotCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.stored)
}

type authFixture struct {
	svc           *SupabaseAuthService
	sessions      *LocalSessionService
	platform      *snapshotPlatform
	store         *memoryRefreshStore
	users         *memoryUsers
	platformHTTP  *httptest.Server
	platformHits  atomic.Int64
	platformReply atomic.Int64 // 0 = 200 with access; otherwise HTTP status
	revoke        atomic.Bool  // when true the platform answers access:false
	now           time.Time
}

const testUID = "68c2fd76-2524-45c3-b7d3-7e24a9144357"

func newAuthFixture(t *testing.T, snapshotAge time.Duration) *authFixture {
	t.Helper()
	f := &authFixture{now: time.Now()}
	f.platformHTTP = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.platformHits.Add(1)
		require.Equal(t, "/platform/permissions/sub2api/"+testUID, r.URL.Path)
		if status := int(f.platformReply.Load()); status != 0 {
			w.WriteHeader(status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if f.revoke.Load() {
			_, _ = w.Write([]byte(`{"permissions":{"access":false,"admin":false},"version":"3"}`))
			return
		}
		_, _ = w.Write([]byte(`{"permissions":{"access":true,"admin":true},"version":"2"}`))
	}))
	t.Cleanup(f.platformHTTP.Close)
	snapshotAt := f.now.Add(-snapshotAge)
	f.platform = &snapshotPlatform{identity: SupabaseIdentity{
		UserID: uuid.MustParse(testUID), Email: "current@example.test", Status: StatusActive, BusinessID: 42, SnapshotAt: &snapshotAt,
	}}
	f.store = newMemoryRefreshStore()
	f.users = &memoryUsers{user: &User{ID: 42, SupabaseUserID: testUID, Email: "stale-native@example.test", Role: RoleAdmin, Status: StatusActive}}
	key := strings.Repeat("k", 32)
	cfg := &config.Config{
		JWT: config.JWTConfig{Secret: strings.Repeat("s", 32), AccessTokenExpireMinutes: 60, RefreshTokenExpireDays: 30},
		Supabase: config.SupabaseConfig{
			Issuer: "https://identity.example.test/auth/v1", ClientID: "sub2api", ClientSecret: "client-secret-0123456789abcdef",
			RedirectURL: "https://sub2api.example.test/api/v1/auth/oidc/callback", PlatformAPIURL: f.platformHTTP.URL,
			PlatformServiceKey: key, PermissionSnapshotTTLSeconds: 60, BridgeSchema: "platform_bridge", HTTPTimeoutSeconds: 2,
		},
	}
	var err error
	f.sessions, err = NewLocalSessionService(cfg, f.users, f.store)
	require.NoError(t, err)
	f.sessions.nowFn = func() time.Time { return f.now }
	f.svc, err = NewSupabaseAuthService(cfg, f.platform, f.sessions)
	require.NoError(t, err)
	f.svc.nowFn = func() time.Time { return f.now }
	return f
}

func (f *authFixture) token(t *testing.T) string {
	t.Helper()
	s, err := f.sessions.Issue(context.Background(), f.users.user)
	require.NoError(t, err)
	return s.AccessToken
}

// ===== 本地会话 =====

func TestLocalSessionVerifyRejectsTamperedExpiredAndWrongAlgorithm(t *testing.T) {
	f := newAuthFixture(t, 0)
	token := f.token(t)
	_, _, err := f.sessions.Verify(token)
	require.NoError(t, err)

	for name, mutate := range map[string]func() string{
		"tampered payload": func() string {
			parts := splitJWT(token)
			return parts[0] + "." + parts[1][:len(parts[1])-2] + "AA." + parts[2]
		},
		"unsigned alg none": func() string {
			parts := splitJWT(token)
			return `{"alg":"none","typ":"JWT"}` + "." + parts[1] + "."
		},
		"expired": func() string {
			f.now = f.now.Add(61 * time.Minute)
			return token
		},
		"garbage": func() string { return "not-a-jwt" },
		"empty":   func() string { return "" },
	} {
		_, _, err := f.sessions.Verify(mutate())
		require.ErrorIs(t, err, ErrSessionInvalid, name)
	}
}

func splitJWT(token string) []string {
	return strings.Split(token, ".")
}

func TestLocalSessionRefreshRotatesAndRejectsReplay(t *testing.T) {
	f := newAuthFixture(t, 0)
	first, err := f.sessions.Issue(context.Background(), f.users.user)
	require.NoError(t, err)
	second, err := f.sessions.Refresh(context.Background(), first.RefreshToken)
	require.NoError(t, err)
	require.NotEqual(t, first.RefreshToken, second.RefreshToken)
	require.Equal(t, 1, f.store.count(), "rotation replaces the old refresh token instead of keeping it")

	_, err = f.sessions.Refresh(context.Background(), first.RefreshToken)
	require.ErrorIs(t, err, ErrSessionInvalid, "a rotated refresh token must never work twice")
	third, err := f.sessions.Refresh(context.Background(), second.RefreshToken)
	require.NoError(t, err)
	require.NotEqual(t, second.RefreshToken, third.RefreshToken)
}

func TestLocalSessionLogoutRevokesWholeFamily(t *testing.T) {
	f := newAuthFixture(t, 0)
	first, err := f.sessions.Issue(context.Background(), f.users.user)
	require.NoError(t, err)
	second, err := f.sessions.Refresh(context.Background(), first.RefreshToken)
	require.NoError(t, err)
	require.NoError(t, f.sessions.Logout(context.Background(), second.AccessToken))
	_, err = f.sessions.Refresh(context.Background(), second.RefreshToken)
	require.ErrorIs(t, err, ErrSessionInvalid, "logout revokes the refresh token")
	require.Equal(t, 0, f.store.count())
	// 已签发的 access token 在到期前仍是合法 JWT（固有无状态属性）；
	// 撤销访问依赖平台权限复核，而不是让 JWT 立即失效。
	_, _, err = f.sessions.Verify(second.AccessToken)
	require.NoError(t, err)
}

func TestLocalSessionRefreshRejectsDisabledUserAndRevokesAll(t *testing.T) {
	f := newAuthFixture(t, 0)
	s, err := f.sessions.Issue(context.Background(), f.users.user)
	require.NoError(t, err)
	f.users.user.Status = StatusDisabled
	_, err = f.sessions.Refresh(context.Background(), s.RefreshToken)
	require.ErrorIs(t, err, ErrPlatformDisabled)
	require.Equal(t, 0, f.store.count(), "refresh by a disabled user revokes every session of that user")
}

// ===== 解析与权限 =====

func TestResolveUserUsesPlatformSnapshotNotLocalRole(t *testing.T) {
	f := newAuthFixture(t, 0)
	token := f.token(t)
	user, identity, err := f.svc.ResolveUser(context.Background(), token)
	require.NoError(t, err)
	require.Equal(t, RoleUser, user.Role, "a locally stored admin role never grants administration")
	require.False(t, identity.IsAdmin)
	require.Equal(t, "current@example.test", user.Email, "email comes from the platform-synced identity")
	require.NotEmpty(t, identity.SessionID)

	f.platform.identity.IsAdmin = true
	user, _, err = f.svc.ResolveUser(context.Background(), token)
	require.NoError(t, err)
	require.Equal(t, RoleAdmin, user.Role)
	require.Zero(t, f.platformHits.Load(), "a fresh snapshot must not call the platform")
}

func TestResolveUserRejectsMissingDisabledAndUnbound(t *testing.T) {
	f := newAuthFixture(t, 0)
	token := f.token(t)
	_, _, err := f.svc.ResolveUser(context.Background(), "garbage")
	require.ErrorIs(t, err, ErrPlatformToken)

	f.platform.identity.Status = StatusDisabled
	_, _, err = f.svc.ResolveUser(context.Background(), token)
	require.ErrorIs(t, err, ErrPlatformDisabled)

	f.platform.identity.Status = StatusActive
	f.platform.err = ErrPlatformIdentity
	_, _, err = f.svc.ResolveUser(context.Background(), token)
	require.ErrorIs(t, err, ErrPlatformIdentity)

	f.platform.err = infraerrors.ServiceUnavailable("PLATFORM_UNAVAILABLE", "offline")
	_, _, err = f.svc.ResolveUser(context.Background(), token)
	require.Equal(t, 503, infraerrors.Code(err))
}

func TestStaleSnapshotRechecksPlatformAndAppliesAnswer(t *testing.T) {
	f := newAuthFixture(t, 2*time.Minute)
	token := f.token(t)
	user, _, err := f.svc.ResolveUser(context.Background(), token)
	require.NoError(t, err)
	require.Equal(t, 1, int(f.platformHits.Load()), "an expired snapshot triggers exactly one recheck")
	require.Equal(t, RoleAdmin, user.Role, "the platform answer is applied")
	require.Equal(t, 1, f.platform.snapshotCount())

	_, _, err = f.svc.ResolveUser(context.Background(), token)
	require.NoError(t, err)
	require.Equal(t, 1, int(f.platformHits.Load()), "the refreshed snapshot is trusted again until it ages out")
}

func TestPlatformRevokingAccessIsAppliedImmediately(t *testing.T) {
	f := newAuthFixture(t, 2*time.Minute)
	f.revoke.Store(true)
	f.platform.provisioned = true // 用户已因先前授予 access 而开通
	token := f.token(t)
	_, _, err := f.svc.ResolveUser(context.Background(), token)
	require.ErrorIs(t, err, ErrPlatformRevoked)
	require.Equal(t, []int64{42}, f.platform.revoked, "revoking access revokes the user's sessions")
	_, _, err = f.svc.ResolveUser(context.Background(), token)
	require.ErrorIs(t, err, ErrPlatformDisabled)
}

func TestPlatformUnavailableKeepsLastSnapshot(t *testing.T) {
	for _, status := range []int{0, 500, 503} {
		f := newAuthFixture(t, 2*time.Minute)
		if status == 0 {
			f.platformHTTP.Close()
		} else {
			f.platformReply.Store(int64(status))
		}
		token := f.token(t)
		_, _, err := f.svc.ResolveUser(context.Background(), token)
		require.NoError(t, err, "a transient platform failure must not lock users out")
		require.Equal(t, 0, f.platform.snapshotCount(), "nothing is persisted when the platform did not answer")
	}
}

func TestPlatformAuthRejectsServiceCredential(t *testing.T) {
	f := newAuthFixture(t, 2*time.Minute)
	f.platformReply.Store(401)
	token := f.token(t)
	_, _, err := f.svc.ResolveUser(context.Background(), token)
	require.ErrorIs(t, err, ErrPlatformToken, "a platform 4xx is a definitive rejection, not a transient failure")
}

func TestUnconfirmedSnapshotNeverAuthorizes(t *testing.T) {
	f := newAuthFixture(t, 0)
	f.platform.identity.SnapshotAt = nil
	_, _, err := f.svc.ResolveUser(context.Background(), f.token(t))
	require.Error(t, err, "a user the platform has never confirmed must not be authorized")
}

// ===== 平台入账 =====

type recordingTransferRepo struct {
	err   error
	calls []struct {
		id     uuid.UUID
		userID int64
		amount float64
	}
}

func (r *recordingTransferRepo) ApplyTransfer(_ context.Context, id uuid.UUID, userID int64, amount float64) error {
	r.calls = append(r.calls, struct {
		id     uuid.UUID
		userID int64
		amount float64
	}{id, userID, amount})
	return r.err
}

func TestCreditTransferIsIdempotentAndValidatesUser(t *testing.T) {
	uid := uuid.MustParse(testUID)
	repo := &recordingTransferRepo{}
	platform := &snapshotPlatform{identity: SupabaseIdentity{UserID: uid, Status: StatusActive, BusinessID: 42}}
	svc := NewCreditTransferService(platform, repo)
	transferID := uuid.New()

	require.NoError(t, svc.Apply(context.Background(), transferID, uid, 5))
	require.Equal(t, 1, len(repo.calls))
	require.Equal(t, int64(42), repo.calls[0].userID)

	repo.err = ErrCreditTransferExists
	require.NoError(t, svc.Apply(context.Background(), transferID, uid, 5), "a redelivered transfer is a success")
	platform.identity.Status = StatusDisabled
	require.ErrorIs(t, svc.Apply(context.Background(), uuid.New(), uid, 5), ErrCreditTransferRejected)
	require.ErrorIs(t, svc.Apply(context.Background(), uuid.New(), uid, 0), ErrCreditTransferRejected)
	require.Equal(t, 2, len(repo.calls), "rejected transfers never reach the ledger")
}
