package repository

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/google/uuid"
)

// creditTransferRepo 以单事务完成「写回执 + 累加余额」，回执主键保证同一兑换单号只入账一次。
type creditTransferRepo struct{ db *sql.DB }

var _ service.CreditTransferRepository = (*creditTransferRepo)(nil)

func NewCreditTransferRepository(db *sql.DB) service.CreditTransferRepository {
	return &creditTransferRepo{db: db}
}

func (r *creditTransferRepo) ApplyTransfer(ctx context.Context, transferID uuid.UUID, userID int64, amount float64) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `INSERT INTO credit_transfer_receipts (transfer_id, user_id, amount)
		VALUES ($1, $2, $3) ON CONFLICT (transfer_id) DO NOTHING`, transferID, userID, amount)
	if err != nil {
		return err
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if inserted == 0 {
		return service.ErrCreditTransferExists
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET balance = balance + $2, updated_at = now() WHERE id = $1`, userID, amount); err != nil {
		return fmt.Errorf("credit transfer balance update: %w", err)
	}
	return tx.Commit()
}
