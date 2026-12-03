package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	infraerrors "github.com/Wei-Shaw/sub2api/internal/pkg/errors"
	"github.com/golang-jwt/jwt/v5"
)

// 本地登录会话（SPEC §9）：sub2api 自己签发并校验，业务 API 不再使用平台 token。
// access token = HS256 JWT（不落库）；refresh token = 随机 32 字节、只存哈希、每次刷新轮换。

var (
	ErrSessionInvalid = infraerrors.Unauthorized("SESSION_INVALID", "Session is invalid or expired")
)

const (
	accessTokenAudience = "sub2api"
	refreshTokenPrefix  = "s2a_rt_"
	refreshTokenBytes   = 32
	minJWTSecretBytes   = 32
)

// RefreshTokenStore 保存 refresh token 哈希；生产为 SQL 实现，测试为内存实现。
type RefreshTokenStore interface {
	// Create 写入新哈希；同一哈希重复写入视为已存在。
	Create(ctx context.Context, row RefreshTokenRow) error
	// Consume 原子地取回并作废哈希对应的 token（轮换）：不存在、已撤销或已过期 → ErrSessionInvalid。
	Consume(ctx context.Context, tokenHash string, now time.Time) (*RefreshTokenRow, error)
	// RevokeFamily 撤销某用户一个 family 下全部 token（登出 / 平台撤销权限）。
	RevokeFamily(ctx context.Context, userID int64, familyID string) error
	// RevokeUser 撤销某用户全部 token。
	RevokeUser(ctx context.Context, userID int64) error
}

type RefreshTokenRow struct {
	TokenHash string
	UserID    int64
	FamilyID  string
	ExpiresAt time.Time
}

type LocalSession struct {
	AccessToken  string
	RefreshToken string
	ExpiresIn    int
	User         *User
}

type sessionClaims struct {
	UID int64  `json:"uid"`
	SID string `json:"sid"`
	jwt.RegisteredClaims
}

type LocalSessionService struct {
	cfg   config.JWTConfig
	users UserRepository
	store RefreshTokenStore
	nowFn func() time.Time
}

func NewLocalSessionService(cfg *config.Config, users UserRepository, store RefreshTokenStore) (*LocalSessionService, error) {
	if len(cfg.JWT.Secret) < minJWTSecretBytes {
		return nil, fmt.Errorf("jwt.secret must be at least %d bytes for local sessions", minJWTSecretBytes)
	}
	if cfg.JWT.AccessTokenExpireMinutes <= 0 || cfg.JWT.RefreshTokenExpireDays <= 0 {
		return nil, fmt.Errorf("jwt.access_token_expire_minutes and jwt.refresh_token_expire_days must be positive")
	}
	return &LocalSessionService{cfg: cfg.JWT, users: users, store: store, nowFn: time.Now}, nil
}

func hashRefreshToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func newRefreshToken() (string, error) {
	buf := make([]byte, refreshTokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate refresh token: %w", err)
	}
	return refreshTokenPrefix + hex.EncodeToString(buf), nil
}

func newFamilyID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate session family: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

func (s *LocalSessionService) accessTokenTTL() time.Duration {
	return time.Duration(s.cfg.AccessTokenExpireMinutes) * time.Minute
}

// Issue 为用户建立新会话（新 family）。
func (s *LocalSessionService) Issue(ctx context.Context, user *User) (*LocalSession, error) {
	familyID, err := newFamilyID()
	if err != nil {
		return nil, err
	}
	refresh, err := s.newRefreshToken(ctx, user.ID, familyID)
	if err != nil {
		return nil, err
	}
	access, err := s.signAccessToken(user.ID, familyID)
	if err != nil {
		return nil, err
	}
	return &LocalSession{AccessToken: access, RefreshToken: refresh, ExpiresIn: int(s.accessTokenTTL().Seconds()), User: user}, nil
}

func (s *LocalSessionService) newRefreshToken(ctx context.Context, userID int64, familyID string) (string, error) {
	token, err := newRefreshToken()
	if err != nil {
		return "", err
	}
	now := s.now()
	row := RefreshTokenRow{
		TokenHash: hashRefreshToken(token),
		UserID:    userID,
		FamilyID:  familyID,
		ExpiresAt: now.Add(time.Duration(s.cfg.RefreshTokenExpireDays) * 24 * time.Hour),
	}
	if err := s.store.Create(ctx, row); err != nil {
		return "", fmt.Errorf("store refresh token: %w", err)
	}
	return token, nil
}

func (s *LocalSessionService) signAccessToken(userID int64, familyID string) (string, error) {
	now := s.now()
	claims := sessionClaims{
		UID: userID,
		SID: familyID,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "sub2api",
			Subject:   fmt.Sprintf("%d", userID),
			Audience:  jwt.ClaimStrings{accessTokenAudience},
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(s.accessTokenTTL())),
		},
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(s.cfg.Secret))
}

// Verify 校验 access token 并返回其声明的用户 ID 与 session family。
func (s *LocalSessionService) Verify(accessToken string) (userID int64, familyID string, err error) {
	if len(accessToken) == 0 || len(accessToken) > 8192 {
		return 0, "", ErrSessionInvalid
	}
	claims := &sessionClaims{}
	_, err = jwt.ParseWithClaims(accessToken, claims, func(*jwt.Token) (any, error) { return []byte(s.cfg.Secret), nil },
		jwt.WithValidMethods([]string{"HS256"}), jwt.WithExpirationRequired(),
		jwt.WithTimeFunc(s.now),
		jwt.WithIssuer("sub2api"), jwt.WithAudience(accessTokenAudience))
	if err != nil || claims.UID <= 0 || claims.SID == "" {
		return 0, "", ErrSessionInvalid
	}
	return claims.UID, claims.SID, nil
}

// Refresh 用 refresh token 换新会话（同 family 轮换）；旧 token 立即失效。
func (s *LocalSessionService) Refresh(ctx context.Context, refreshToken string) (*LocalSession, error) {
	if len(refreshToken) < len(refreshTokenPrefix)+refreshTokenBytes*2 || len(refreshToken) > 256 {
		return nil, ErrSessionInvalid
	}
	row, err := s.store.Consume(ctx, hashRefreshToken(refreshToken), s.now())
	if err != nil {
		return nil, ErrSessionInvalid
	}
	user, err := s.users.GetByID(ctx, row.UserID)
	if err != nil || user.DeletedAt != nil {
		return nil, ErrSessionInvalid
	}
	if !user.IsActive() {
		_ = s.store.RevokeUser(ctx, user.ID)
		return nil, ErrPlatformDisabled
	}
	next, err := s.newRefreshToken(ctx, row.UserID, row.FamilyID)
	if err != nil {
		return nil, err
	}
	access, err := s.signAccessToken(row.UserID, row.FamilyID)
	if err != nil {
		return nil, err
	}
	return &LocalSession{AccessToken: access, RefreshToken: next, ExpiresIn: int(s.accessTokenTTL().Seconds()), User: user}, nil
}

// Logout 撤销 access token 所属 family。
func (s *LocalSessionService) Logout(ctx context.Context, accessToken string) error {
	_, familyID, err := s.Verify(accessToken)
	if err != nil {
		return err
	}
	return s.store.RevokeFamily(ctx, 0, familyID)
}

func (s *LocalSessionService) now() time.Time {
	if s.nowFn != nil {
		return s.nowFn()
	}
	return time.Now()
}
