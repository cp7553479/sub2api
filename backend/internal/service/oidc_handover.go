package service

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"time"

	"github.com/redis/go-redis/v9"
)

// OIDC 回调的会话交付：后端不把 token 放进 URL，而是签发一次性中间码，
// 前端用它换取会话（10 秒有效、只能用一次）。
const (
	oidcHandoverTTL    = 10 * time.Second
	oidcHandoverPrefix = "oidc:handover:"
)

var ErrOIDCHandover = errors.New("oidc handover is invalid or expired")

type OIDCHandoverStore interface {
	Put(ctx context.Context, code, sessionJSON string) error
	Take(ctx context.Context, code string) (string, error)
}

type redisOIDCHandover struct{ client *redis.Client }

func NewOIDCHandoverStore(client *redis.Client) OIDCHandoverStore {
	return redisOIDCHandover{client: client}
}

func (s redisOIDCHandover) Put(ctx context.Context, code, sessionJSON string) error {
	return s.client.Set(ctx, oidcHandoverPrefix+code, sessionJSON, oidcHandoverTTL).Err()
}

func (s redisOIDCHandover) Take(ctx context.Context, code string) (string, error) {
	v, err := s.client.GetDel(ctx, oidcHandoverPrefix+code).Result()
	if errors.Is(err, redis.Nil) {
		return "", ErrOIDCHandover
	}
	if err != nil {
		return "", err
	}
	return v, nil
}

// NewHandoverCode 生成一次性中间码（32 字节随机）。
func NewHandoverCode() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
