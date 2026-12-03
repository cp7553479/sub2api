package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	infraerrors "github.com/Wei-Shaw/sub2api/internal/pkg/errors"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// testServiceKey 是测试内 sub2api 与模拟平台共享的服务密钥。
const testServiceKey = "service-key-0123456789abcdef0123456789"

// ===== 测试替身 =====

type memoryOIDCState struct {
	mu    sync.Mutex
	items map[string]string
}

func (s *memoryOIDCState) Put(_ context.Context, state, value string, _ time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items[state] = value
	return nil
}

func (s *memoryOIDCState) Take(_ context.Context, state string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.items[state]
	if !ok {
		return "", ErrOIDCState
	}
	delete(s.items, state)
	return v, nil
}

// fakeOIDCProvider 模拟平台的 OAuth 2.1 / OIDC Provider：discovery、JWKS 与 token 端点，
// 用 ES256 真实签发 ID token，并记录 token 请求里的客户端凭据与 PKCE verifier。
type fakeOIDCProvider struct {
	server     *httptest.Server
	key        *ecdsa.PrivateKey
	nonce      string
	subject    string
	audience   string // ID token 的 aud；为空时取 client
	jwksX      string // JWKS 固定公布创建时的公钥，便于表达「签名密钥与公布公钥不一致」
	jwksY      string
	mu         sync.Mutex
	tokenCalls []map[string]string
	basics     []string
}

func newFakeOIDCProvider(t *testing.T) *fakeOIDCProvider {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	p := &fakeOIDCProvider{key: key, subject: uuid.NewString(), audience: "sub2api-client",
		jwksX: base64.RawURLEncoding.EncodeToString(key.X.FillBytes(make([]byte, 32))),
		jwksY: base64.RawURLEncoding.EncodeToString(key.Y.FillBytes(make([]byte, 32)))}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": p.server.URL, "authorization_endpoint": p.server.URL + "/authorize",
			"token_endpoint": p.server.URL + "/token", "jwks_uri": p.server.URL + "/keys",
			"id_token_signing_alg_values_supported": []string{"ES256"},
			"response_types_supported":              []string{"code"}, "subject_types_supported": []string{"public"},
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{
			"kty": "EC", "crv": "P-256", "kid": "platform-key", "alg": "ES256", "use": "sig",
			"x": p.jwksX,
			"y": p.jwksY,
		}}})
	})
	// 模拟平台的权限查询（/api/platform/permissions/sub2api/{uid}）：只对授予过 access 的身份返回权限
	mux.HandleFunc("/api/platform/permissions/sub2api/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") != "Bearer "+testServiceKey {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if strings.TrimPrefix(r.URL.Path, "/api/platform/permissions/sub2api/") != p.subject {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(`{"permissions":{"access":true,"admin":false},"version":"1"}`))
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = r.ParseForm()
		p.mu.Lock()
		p.tokenCalls = append(p.tokenCalls, map[string]string{
			"grant_type": r.Form.Get("grant_type"), "code": r.Form.Get("code"),
			"redirect_uri": r.Form.Get("redirect_uri"), "code_verifier": r.Form.Get("code_verifier"),
			"client_id_body": r.Form.Get("client_id"), "client_secret_body": r.Form.Get("client_secret"),
		})
		p.basics = append(p.basics, r.Header.Get("Authorization"))
		p.mu.Unlock()
		now := time.Now()
		token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
			"iss": p.server.URL, "sub": p.subject, "aud": p.audience, "exp": now.Add(time.Hour).Unix(),
			"iat": now.Unix(), "nonce": p.nonce, "email": "user@example.test",
		})
		token.Header["kid"] = "platform-key"
		idToken, err := token.SignedString(p.key)
		if err != nil {
			w.WriteHeader(500)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "platform-access", "token_type": "Bearer", "expires_in": 3600,
			"refresh_token": "platform-refresh", "id_token": idToken,
		})
	})
	p.server = httptest.NewServer(mux)
	t.Cleanup(p.server.Close)
	return p
}

type oidcFixture struct {
	svc      *OIDCAuthService
	sessions *LocalSessionService
	platform *snapshotPlatform
	users    *memoryUsers
	provider *fakeOIDCProvider
	states   *memoryOIDCState
	store    *memoryRefreshStore
}

func newOIDCFixture(t *testing.T) *oidcFixture {
	t.Helper()
	provider := newFakeOIDCProvider(t)
	f := &oidcFixture{provider: provider, states: &memoryOIDCState{items: map[string]string{}}, store: newMemoryRefreshStore()}
	subject, err := uuid.Parse(provider.subject)
	require.NoError(t, err)
	f.users = &memoryUsers{user: &User{ID: 42, SupabaseUserID: subject.String(), Email: "user@example.test", Role: RoleUser, Status: StatusActive}}
	// 该身份已由平台授予 access：用户已开通，快照为新鲜（无需在登录时回查平台）
	confirmed := time.Now()
	f.platform = &snapshotPlatform{identity: SupabaseIdentity{UserID: subject, Email: "user@example.test", Status: StatusActive, BusinessID: 42, SnapshotAt: &confirmed}, provisioned: true}
	cfg := &config.Config{
		JWT: config.JWTConfig{Secret: strings.Repeat("s", 32), AccessTokenExpireMinutes: 60, RefreshTokenExpireDays: 30},
		Supabase: config.SupabaseConfig{
			Issuer: provider.server.URL, ClientID: "sub2api-client", ClientSecret: "client-secret-0123456789abcdef",
			RedirectURL: "https://sub2api.example.test/api/v1/auth/oidc/callback", PlatformAPIURL: provider.server.URL + "/api",
			PlatformServiceKey: testServiceKey, PermissionSnapshotTTLSeconds: 60, BridgeSchema: "platform_bridge", HTTPTimeoutSeconds: 2,
		},
	}
	f.sessions, err = NewLocalSessionService(cfg, f.users, f.store)
	require.NoError(t, err)
	f.svc, err = NewOIDCAuthService(cfg, f.sessions, f.platform, f.states)
	require.NoError(t, err)
	return f
}

// begin performs Begin and returns the authorize URL parameters plus the state.
func (f *oidcFixture) begin(t *testing.T) url.Values {
	t.Helper()
	target, err := f.svc.Begin(context.Background())
	require.NoError(t, err)
	parsed, err := url.Parse(target)
	require.NoError(t, err)
	return parsed.Query()
}

// ===== 用例 =====

func TestOIDCBeginBuildsAPKCEAuthorizationRequest(t *testing.T) {
	f := newOIDCFixture(t)
	q := f.begin(t)
	require.Equal(t, "code", q.Get("response_type"))
	require.Equal(t, "sub2api-client", q.Get("client_id"))
	require.Equal(t, "https://sub2api.example.test/api/v1/auth/oidc/callback", q.Get("redirect_uri"))
	require.Equal(t, "S256", q.Get("code_challenge_method"))
	require.Len(t, q.Get("code_challenge"), 43)
	require.NotEmpty(t, q.Get("state"))
	// nonce 与 state 是彼此独立的随机值，不能由 state 推出
	require.NotEqual(t, q.Get("state"), q.Get("nonce"))
	require.Len(t, f.states.items, 1, "the state is stored exactly once")
}

func TestOIDCCompleteExchangesCodeWithClientCredentialsAndVerifiesIDToken(t *testing.T) {
	f := newOIDCFixture(t)
	q := f.begin(t)
	f.provider.nonce = q.Get("nonce")
	session, err := f.svc.Complete(context.Background(), "auth-code", q.Get("state"))
	require.NoError(t, err)

	require.Len(t, f.provider.tokenCalls, 1)
	call := f.provider.tokenCalls[0]
	require.Equal(t, "authorization_code", call["grant_type"])
	require.Equal(t, "auth-code", call["code"])
	require.Equal(t, "https://sub2api.example.test/api/v1/auth/oidc/callback", call["redirect_uri"])
	// confidential client：凭据经 Basic 头发送，不进请求体
	require.Equal(t, "Basic "+base64.StdEncoding.EncodeToString([]byte("sub2api-client:client-secret-0123456789abcdef")), f.provider.basics[0])
	require.Empty(t, call["client_secret_body"])
	// PKCE：token 请求携带的 verifier 与授权请求中的 challenge 对应
	sum := sha256.Sum256([]byte(call["code_verifier"]))
	require.Equal(t, q.Get("code_challenge"), base64.RawURLEncoding.EncodeToString(sum[:]))

	// 结果是 sub2api 自己签发的本地会话，而不是平台 token
	uid, _, err := f.sessions.Verify(session.AccessToken)
	require.NoError(t, err)
	require.Equal(t, int64(42), uid)
	require.NotEqual(t, "platform-access", session.AccessToken)
	require.Equal(t, 1, f.store.count())
}

func TestOIDCCompleteRejectsForgedAndReplayedRequests(t *testing.T) {
	t.Run("state can only be used once", func(t *testing.T) {
		f := newOIDCFixture(t)
		q := f.begin(t)
		f.provider.nonce = q.Get("nonce")
		_, err := f.svc.Complete(context.Background(), "code", q.Get("state"))
		require.NoError(t, err)
		_, err = f.svc.Complete(context.Background(), "code", q.Get("state"))
		require.ErrorIs(t, err, ErrOIDCState)
		require.Len(t, f.provider.tokenCalls, 1, "a replayed state never reaches the token endpoint")
	})
	t.Run("unknown or missing state", func(t *testing.T) {
		f := newOIDCFixture(t)
		for _, s := range []struct{ code, state string }{{"code", "unknown"}, {"code", ""}, {"", "known"}} {
			_, err := f.svc.Complete(context.Background(), s.code, s.state)
			require.ErrorIs(t, err, ErrOIDCState)
		}
	})
	t.Run("mismatched nonce", func(t *testing.T) {
		f := newOIDCFixture(t)
		q := f.begin(t)
		f.provider.nonce = "attacker-nonce"
		_, err := f.svc.Complete(context.Background(), "code", q.Get("state"))
		require.ErrorIs(t, err, ErrOIDCExchange)
		require.Equal(t, 0, f.store.count())
	})
	t.Run("ID token issued for another client", func(t *testing.T) {
		f := newOIDCFixture(t)
		q := f.begin(t)
		f.provider.nonce = q.Get("nonce")
		f.provider.audience = "other-client"
		_, err := f.svc.Complete(context.Background(), "code", q.Get("state"))
		require.ErrorIs(t, err, ErrOIDCExchange)
		require.Equal(t, 0, f.store.count(), "a token for another client never creates a session")
	})
	t.Run("ID token with the wrong signing key", func(t *testing.T) {
		f := newOIDCFixture(t)
		q := f.begin(t)
		f.provider.nonce = q.Get("nonce")
		other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		f.provider.key = other // 签名密钥与 JWKS 公布的公钥不匹配
		_, err = f.svc.Complete(context.Background(), "code", q.Get("state"))
		require.ErrorIs(t, err, ErrOIDCExchange)
		require.Equal(t, 0, f.store.count())
	})
}

func TestOIDCCompleteOnlySignsInUsersThePlatformGrantedAccess(t *testing.T) {
	t.Run("identity the platform never granted is refused", func(t *testing.T) {
		f := newOIDCFixture(t)
		q := f.begin(t)
		f.provider.nonce = q.Get("nonce")
		f.platform.identity.UserID = uuid.New() // token 的 sub 在平台上没有对应的身份
		_, err := f.svc.Complete(context.Background(), "code", q.Get("state"))
		require.ErrorIs(t, err, ErrOIDCNotAuthorized)
		require.Equal(t, 0, f.store.count(), "no session is created for an identity without access")
	})
	t.Run("a newly granted identity is confirmed at sign-in", func(t *testing.T) {
		f := newOIDCFixture(t)
		q := f.begin(t)
		f.provider.nonce = q.Get("nonce")
		f.platform.identity.SnapshotAt = nil // 角色刚分配、推送未到：本地还没有该身份的权限快照
		session, err := f.svc.Complete(context.Background(), "code", q.Get("state"))
		require.NoError(t, err)
		require.Equal(t, 1, f.platform.snapshotCount(), "sign-in fetched the snapshot from the platform")
		require.NotNil(t, f.platform.identity.SnapshotAt)
		uid, _, err := f.sessions.Verify(session.AccessToken)
		require.NoError(t, err)
		require.Equal(t, int64(42), uid)
	})
	t.Run("platform unavailable while confirming an identity fails closed as a service error", func(t *testing.T) {
		f := newOIDCFixture(t)
		q := f.begin(t)
		f.provider.nonce = q.Get("nonce")
		f.platform.identity.SnapshotAt = nil
		f.svc.refresher.client.Transport = failingTransport{}
		_, err := f.svc.Complete(context.Background(), "code", q.Get("state"))
		require.Equal(t, 503, infraerrors.Code(err), "an unreachable platform must not be reported as 'not authorized'")
		require.Equal(t, 0, f.store.count())
	})
	t.Run("disabled user", func(t *testing.T) {
		f := newOIDCFixture(t)
		q := f.begin(t)
		f.provider.nonce = q.Get("nonce")
		f.platform.identity.Status = StatusDisabled
		_, err := f.svc.Complete(context.Background(), "code", q.Get("state"))
		require.ErrorIs(t, err, ErrOIDCNotAuthorized)
		require.Equal(t, 0, f.store.count())
	})
	t.Run("tokens are not persisted beyond the session", func(t *testing.T) {
		f := newOIDCFixture(t)
		q := f.begin(t)
		f.provider.nonce = q.Get("nonce")
		_, err := f.svc.Complete(context.Background(), "code", q.Get("state"))
		require.NoError(t, err)
		require.Empty(t, f.states.items, "state and nonce are consumed")
	})
}

// failingTransport makes every request to the platform fail at the network level.
type failingTransport struct{}

func (failingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("platform unreachable")
}
