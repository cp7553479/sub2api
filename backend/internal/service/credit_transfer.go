package service

import (
	"context"
	"errors"
	"fmt"
	"math"

	infraerrors "github.com/Wei-Shaw/sub2api/internal/pkg/errors"
	"github.com/google/uuid"
)

// 平台积分兑换入账（SPEC §9）。兑换单号是两侧共用的幂等键。
// 入账与回执在同一事务内完成：回执主键冲突即重复投递，不重复加余额。

// MaxCreditTransferAmount 是单笔兑换上限，与平台的发起端一致。
const MaxCreditTransferAmount = 1_000_000

var (
	ErrCreditTransferRejected = infraerrors.Forbidden("CREDIT_TRANSFER_REJECTED", "transfer cannot be applied")
)

type CreditTransferRepository interface {
	// ApplyTransferInserts 在一个事务内写回执并累加余额；单号已存在 → ErrCreditTransferExists。
	ApplyTransfer(ctx context.Context, transferID uuid.UUID, userID int64, amount float64) error
}

var ErrCreditTransferExists = errors.New("credit transfer already applied")

type CreditTransferService struct {
	platform PlatformIdentityRepository
	repo     CreditTransferRepository
}

func NewCreditTransferService(platform PlatformIdentityRepository, repo CreditTransferRepository) *CreditTransferService {
	return &CreditTransferService{platform: platform, repo: repo}
}

// Apply 校验目标用户后入账。重复投递是成功（幂等）；用户不满足条件返回 4xx 类错误供平台退回。
func (s *CreditTransferService) Apply(ctx context.Context, transferID uuid.UUID, uid uuid.UUID, amount float64) error {
	if amount <= 0 || amount > MaxCreditTransferAmount || math.IsNaN(amount) || math.IsInf(amount, 0) {
		return ErrCreditTransferRejected
	}
	identity, err := s.platform.GetUser(ctx, uid)
	if err != nil {
		return ErrCreditTransferRejected
	}
	if identity.Status != StatusActive {
		return ErrCreditTransferRejected
	}
	err = s.repo.ApplyTransfer(ctx, transferID, identity.BusinessID, amount)
	if errors.Is(err, ErrCreditTransferExists) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("apply credit transfer: %w", err)
	}
	return nil
}
