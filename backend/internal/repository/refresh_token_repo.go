package repository

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/service"
)

// refresh_token_repo 是 service.RefreshTokenStore 的 SQL 实现：只存哈希，按 family 撤销。
type refreshTokenRepo struct{ db *sql.DB }

var _ service.RefreshTokenStore = (*refreshTokenRepo)(nil)

func NewRefreshTokenStore(db *sql.DB) service.RefreshTokenStore {
	return &refreshTokenRepo{db: db}
}

func (r *refreshTokenRepo) Create(ctx context.Context, row service.RefreshTokenRow) error {
	_, err := r.db.ExecContext(ctx, `INSERT INTO refresh_tokens (token_hash, user_id, family_id, expires_at)
		VALUES ($1, $2, $3, $4) ON CONFLICT (token_hash) DO NOTHING`,
		row.TokenHash, row.UserID, row.FamilyID, row.ExpiresAt)
	if err != nil {
		return err
	}
	return nil
}

// Consume 原子取回并作废（轮换）：不存在、已撤销或已过期均返回 ErrSessionInvalid。
func (r *refreshTokenRepo) Consume(ctx context.Context, tokenHash string, now time.Time) (*service.RefreshTokenRow, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	row := &service.RefreshTokenRow{}
	err = tx.QueryRowContext(ctx, `SELECT token_hash, user_id, family_id, expires_at FROM refresh_tokens
		WHERE token_hash=$1 AND revoked_at IS NULL AND expires_at > $2 FOR UPDATE`, tokenHash, now).
		Scan(&row.TokenHash, &row.UserID, &row.FamilyID, &row.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, service.ErrSessionInvalid
	}
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE refresh_tokens SET revoked_at=now() WHERE token_hash=$1`, tokenHash); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return row, nil
}

func (r *refreshTokenRepo) RevokeFamily(ctx context.Context, userID int64, familyID string) error {
	_, err := r.db.ExecContext(ctx, `UPDATE refresh_tokens SET revoked_at=now()
		WHERE family_id=$1 AND revoked_at IS NULL AND ($2 = 0 OR user_id = $2)`, familyID, userID)
	if err != nil {
		return err
	}
	return nil
}

func (r *refreshTokenRepo) RevokeUser(ctx context.Context, userID int64) error {
	_, err := r.db.ExecContext(ctx, `UPDATE refresh_tokens SET revoked_at=now()
		WHERE user_id=$1 AND revoked_at IS NULL`, userID)
	if err != nil {
		return err
	}
	return nil
}
