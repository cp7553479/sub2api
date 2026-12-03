package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	infraerrors "github.com/Wei-Shaw/sub2api/internal/pkg/errors"
	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"golang.org/x/oauth2"
)

// OIDC 登录（SPEC §9）：平台是唯一身份提供方。这里只从 ID token 取 iss + sub，
// 然后用本地会话登录已被平台授予 access 的用户；不保存任何平台凭据。

const (
	oidcStateTTL    = 10 * time.Minute
	oidcStatePrefix = "oidc:state:"
	oidcScope       = "openid email profile"
)

var (
	ErrOIDCState         = infraerrors.Unauthorized("OIDC_STATE_INVALID", "Login state is invalid or expired")
	ErrOIDCExchange      = infraerrors.Unauthorized("OIDC_EXCHANGE_FAILED", "Could not sign in with the platform account")
	ErrOIDCNotAuthorized = infraerrors.Forbidden("USER_NOT_AUTHORIZED", "This platform account has not been granted access")
)

// OIDCStateStore 保存一次性的 state → nonce|code_verifier（生产为 Redis，测试为内存）。
type OIDCStateStore interface {
	Put(ctx context.Context, state, value string, ttl time.Duration) error
	// Take 取回并删除；不存在 → ErrOIDCState。
	Take(ctx context.Context, state string) (string, error)
}

type redisOIDCState struct{ client *redis.Client }

func NewOIDCStateStore(client *redis.Client) OIDCStateStore { return redisOIDCState{client: client} }

func (s redisOIDCState) Put(ctx context.Context, state, value string, ttl time.Duration) error {
	return s.client.Set(ctx, oidcStatePrefix+state, value, ttl).Err()
}

func (s redisOIDCState) Take(ctx context.Context, state string) (string, error) {
	value, err := s.client.GetDel(ctx, oidcStatePrefix+state).Result()
	if errors.Is(err, redis.Nil) {
		return "", ErrOIDCState
	}
	if err != nil {
		return "", infraerrors.ServiceUnavailable("OIDC_STATE_UNAVAILABLE", "Cannot read login state").WithCause(err)
	}
	return value, nil
}

type OIDCAuthService struct {
	cfg       config.SupabaseConfig
	sessions  *LocalSessionService
	platform  PlatformIdentityRepository
	refresher *SnapshotRefresher
	states    OIDCStateStore
	conf      oauth2.Config
	verify    func(ctx context.Context, rawIDToken string) (*oidc.IDToken, error)
	exchange  func(ctx context.Context, code, codeVerifier string) (*oauth2.Token, error)
}

func NewOIDCAuthService(cfg *config.Config, sessions *LocalSessionService, platform PlatformIdentityRepository, states OIDCStateStore) (*OIDCAuthService, error) {
	if err := cfg.Supabase.Validate(); err != nil {
		return nil, err
	}
	if sessions == nil || states == nil {
		return nil, fmt.Errorf("oidc: session service and state store are required")
	}
	httpClient := &http.Client{Timeout: time.Duration(cfg.Supabase.HTTPTimeoutSeconds) * time.Second}
	ctx := oidc.ClientContext(context.Background(), httpClient)
	provider, err := oidc.NewProvider(ctx, cfg.Supabase.Issuer)
	if err != nil {
		return nil, fmt.Errorf("discover oidc provider: %w", err)
	}
	s := &OIDCAuthService{
		cfg: cfg.Supabase, sessions: sessions, platform: platform, states: states,
		refresher: newSnapshotRefresher(cfg, platform),
		conf: oauth2.Config{
			ClientID: cfg.Supabase.ClientID, ClientSecret: cfg.Supabase.ClientSecret,
			Endpoint: provider.Endpoint(), RedirectURL: cfg.Supabase.RedirectURL, Scopes: []string{oidcScope},
		},
	}
	s.verify = func(ctx context.Context, raw string) (*oidc.IDToken, error) {
		return provider.Verifier(&oidc.Config{ClientID: cfg.Supabase.ClientID}).Verify(ctx, raw)
	}
	s.exchange = func(ctx context.Context, code, codeVerifier string) (*oauth2.Token, error) {
		return s.conf.Exchange(oidc.ClientContext(ctx, httpClient), code, oauth2.SetAuthURLParam("code_verifier", codeVerifier))
	}
	return s, nil
}

func oidcRandomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random value: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// Begin 返回授权地址。state、nonce、PKCE verifier 均为独立随机值；nonce 与 verifier 以 state 为键一次性保存。
func (s *OIDCAuthService) Begin(ctx context.Context) (string, error) {
	state, err := oidcRandomHex(32)
	if err != nil {
		return "", err
	}
	nonce, err := oidcRandomHex(32)
	if err != nil {
		return "", err
	}
	verifier, err := oidcRandomHex(64)
	if err != nil {
		return "", err
	}
	if err := s.states.Put(ctx, state, nonce+"|"+verifier, oidcStateTTL); err != nil {
		return "", err
	}
	challenge := sha256.Sum256([]byte(verifier))
	query := url.Values{
		"response_type":         {"code"},
		"client_id":             {s.cfg.ClientID},
		"redirect_uri":          {s.cfg.RedirectURL},
		"scope":                 {oidcScope},
		"state":                 {state},
		"nonce":                 {nonce},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"code_challenge_method": {"S256"},
	}
	return s.conf.Endpoint.AuthURL + "?" + query.Encode(), nil
}

// Complete 处理回调：校验 state → 换 token → 验 ID token（签名/iss/aud/exp/nonce）→ 取 sub → 本地会话登录。
func (s *OIDCAuthService) Complete(ctx context.Context, code, state string) (*LocalSession, error) {
	if code == "" || state == "" {
		return nil, ErrOIDCState
	}
	stored, err := s.states.Take(ctx, state)
	if err != nil {
		return nil, err
	}
	nonce, verifier, ok := strings.Cut(stored, "|")
	if !ok || nonce == "" || verifier == "" {
		return nil, ErrOIDCState
	}
	token, err := s.exchange(ctx, code, verifier)
	if err != nil {
		return nil, ErrOIDCExchange
	}
	rawID, ok := token.Extra("id_token").(string)
	if !ok || rawID == "" {
		return nil, ErrOIDCExchange
	}
	idToken, err := s.verify(ctx, rawID)
	if err != nil || idToken.Nonce != nonce {
		return nil, ErrOIDCExchange
	}
	sub, err := uuid.Parse(idToken.Subject)
	if err != nil || sub == uuid.Nil {
		return nil, ErrOIDCExchange
	}
	// 登录准入：只登录平台已授予 access 的 active 用户。用户本身由平台在授予 access 时开通，
	// 这里不创建用户；若该身份从未被平台确认过（例如角色刚分配、推送未到），登录时向平台取一次。
	identity, err := s.platform.GetUser(ctx, sub)
	if err != nil || identity.SnapshotAt == nil {
		identity, err = s.refresher.Apply(ctx, sub)
		if err != nil {
			if errors.Is(err, ErrPlatformIdentity) {
				return nil, ErrOIDCNotAuthorized
			}
			return nil, err
		}
	}
	if identity.Status != StatusActive || identity.SnapshotAt == nil {
		return nil, ErrOIDCNotAuthorized
	}
	return s.sessions.Issue(ctx, &User{ID: identity.BusinessID, SupabaseUserID: sub.String(), Email: identity.Email})
}
