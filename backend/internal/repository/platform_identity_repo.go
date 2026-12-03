package repository

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	infraerrors "github.com/Wei-Shaw/sub2api/internal/pkg/errors"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/google/uuid"
	"github.com/lib/pq"
)

// 平台身份的本地落地（SPEC §9）：sub2api 不再读取 auth.* / app_users / 桥接视图。
// 已绑定用户的 role/status/permission_version 由平台快照写入；本仓储只读写本地 users 表。
type platformIdentityRepository struct {
	db            *sql.DB
	sessions      service.RefreshTokenStore
	usersTable    string
	platformUsers string // 平台只读桥 platform_users：开通用户时按 UUID 取当前邮箱
}

var _ service.PlatformIdentityRepository = (*platformIdentityRepository)(nil)

func NewPlatformIdentityRepository(db *sql.DB, cfg *config.Config, sessions service.RefreshTokenStore) (service.PlatformIdentityRepository, error) {
	if err := cfg.Supabase.Validate(); err != nil {
		return nil, err
	}
	// 启动自检：平台注销清理触发器必须满足 owner/definer/search_path 契约（C 阶段安装）。
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(cfg.Supabase.HTTPTimeoutSeconds)*time.Second)
	defer cancel()
	var ready bool
	err := db.QueryRowContext(ctx, `SELECT EXISTS (
  SELECT 1 FROM pg_catalog.pg_trigger t
  JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid
  JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
  JOIN pg_catalog.pg_roles owner ON owner.oid=p.proowner
  JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
  JOIN pg_catalog.pg_namespace tn ON tn.oid=c.relnamespace
  WHERE tn.nspname='public' AND c.relname='app_users' AND t.tgname='sub2api_on_platform_user_deleted'
  AND t.tgenabled IN ('O','A') AND NOT t.tgisinternal AND t.tgtype=9
  AND n.nspname=$1 AND p.proname='disable_deleted_user' AND p.prosecdef
  AND owner.rolname='sub2api_cleanup'
  AND NOT (owner.rolcanlogin OR owner.rolsuper OR owner.rolinherit OR owner.rolcreatedb
           OR owner.rolcreaterole OR owner.rolbypassrls OR owner.rolreplication)
  AND NOT pg_catalog.pg_has_role(current_user,owner.oid,'MEMBER')
  AND (SELECT count(*)=1 AND bool_and(replace(setting,' ','')=$2)
       FROM unnest(p.proconfig) setting WHERE split_part(setting,'=',1)='search_path'))`,
		cfg.Supabase.BridgeSchema, "search_path=pg_catalog,"+cfg.Database.Schema+",pg_temp").Scan(&ready)
	if err != nil {
		return nil, fmt.Errorf("check platform identity cleanup: %w", err)
	}
	if !ready {
		return nil, fmt.Errorf("platform identity cleanup does not satisfy the required trigger, role and search_path contract")
	}
	return &platformIdentityRepository{
		db: db, sessions: sessions,
		usersTable:    pq.QuoteIdentifier(cfg.Database.Schema) + ".users",
		platformUsers: pq.QuoteIdentifier(cfg.Supabase.BridgeSchema) + ".platform_users",
	}, nil
}

const identityColumns = `supabase_user_id, email, status, (role = 'admin'), id, permission_version`

func scanIdentity(row *sql.Row) (*service.SupabaseIdentity, error) {
	identity := &service.SupabaseIdentity{}
	var uid []byte
	err := row.Scan(&uid, &identity.Email, &identity.Status, &identity.IsAdmin, &identity.BusinessID, &identity.SnapshotAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, service.ErrPlatformIdentity
	}
	if err != nil {
		return nil, infraerrors.ServiceUnavailable("PLATFORM_UNAVAILABLE", "Cannot read local identity state").WithCause(err)
	}
	parsed, err := uuid.FromBytes(uid)
	if err != nil {
		return nil, service.ErrPlatformIdentity
	}
	identity.UserID = parsed
	return identity, nil
}

func (r *platformIdentityRepository) GetUser(ctx context.Context, userID uuid.UUID) (*service.SupabaseIdentity, error) {
	return scanIdentity(r.db.QueryRowContext(ctx, `SELECT `+identityColumns+` FROM `+r.usersTable+` WHERE supabase_user_id=$1 AND deleted_at IS NULL`, userID))
}

// RequireBusinessUser 不存在/未绑定/已软删 → 401；停用 → 403。
func (r *platformIdentityRepository) RequireBusinessUser(ctx context.Context, userID int64) (*service.SupabaseIdentity, error) {
	identity, err := scanIdentity(r.db.QueryRowContext(ctx, `SELECT `+identityColumns+` FROM `+r.usersTable+` WHERE id=$1 AND supabase_user_id IS NOT NULL AND deleted_at IS NULL`, userID))
	if err != nil {
		return nil, err
	}
	if identity.Status != service.StatusActive {
		return nil, service.ErrPlatformDisabled
	}
	return identity, nil
}

// StoreSnapshot 落地平台的明确答复，并保证重复下发结果一致：
//   - 授予 access：开通（或恢复）该 UUID 的业务用户，邮箱取自平台只读桥，role 以快照为准。
//   - 撤销 access：停用已存在的用户并撤销其全部会话；从未开通的身份不建行。
//   - 管理员权限被收回：同样撤销会话，使已签发的管理会话立即失效。
//
// 平台身份不存在/未激活、或该 UUID 已软删时没有可开通的对象。这是既定结局而不是错误，
// 按幂等成功返回（保持停用）——报告为 4xx 会让平台把这次同步永久标记为失败。
func (r *platformIdentityRepository) StoreSnapshot(ctx context.Context, userID uuid.UUID, snapshot *service.PermissionSnapshot) (*service.SupabaseIdentity, error) {
	if snapshot == nil {
		return nil, fmt.Errorf("snapshot is required")
	}
	role, status := service.RoleUser, service.StatusDisabled
	if snapshot.Admin {
		role = service.RoleAdmin
	}
	if snapshot.Access {
		status = service.StatusActive
	}
	if snapshot.Access {
		var businessID int64
		err := r.db.QueryRowContext(ctx, `INSERT INTO `+r.usersTable+` (supabase_user_id, email, role, status, permission_version)
			SELECT p.supabase_user_id, p.email, $2, $3, now() FROM `+r.platformUsers+` p
			WHERE p.supabase_user_id=$1 AND p.status='active'
			ON CONFLICT (supabase_user_id) DO UPDATE
			SET email = EXCLUDED.email, role = EXCLUDED.role, status = EXCLUDED.status, permission_version = now(), updated_at = now()
			WHERE `+r.usersTable+`.deleted_at IS NULL
			RETURNING id`, userID, role, status).Scan(&businessID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, infraerrors.ServiceUnavailable("PLATFORM_UNAVAILABLE", "Cannot store platform permission snapshot").WithCause(err)
		}
		identity, err := r.GetUser(ctx, userID)
		if errors.Is(err, service.ErrPlatformIdentity) {
			return &service.SupabaseIdentity{UserID: userID, Status: status, SnapshotAt: ptrTime(time.Now())}, nil
		}
		if err != nil {
			return nil, err
		}
		if !snapshot.Admin && r.sessions != nil {
			_ = r.sessions.RevokeUser(ctx, businessID)
		}
		return identity, nil
	}
	result, err := r.db.ExecContext(ctx, `UPDATE `+r.usersTable+`
		SET role=$2, status=$3, permission_version=now(), updated_at=now()
		WHERE supabase_user_id=$1 AND deleted_at IS NULL`, userID, role, status)
	if err != nil {
		return nil, infraerrors.ServiceUnavailable("PLATFORM_UNAVAILABLE", "Cannot store platform permission snapshot").WithCause(err)
	}
	if affected, _ := result.RowsAffected(); affected > 0 && r.sessions != nil {
		if identity, getErr := r.GetUser(ctx, userID); getErr == nil {
			_ = r.sessions.RevokeUser(ctx, identity.BusinessID)
		}
	}
	if identity, getErr := r.GetUser(ctx, userID); getErr == nil {
		return identity, nil
	}
	return &service.SupabaseIdentity{UserID: userID, Status: status, SnapshotAt: ptrTime(time.Now())}, nil
}

func (r *platformIdentityRepository) FirstAdminEmail(ctx context.Context) (string, error) {
	var email string
	err := r.db.QueryRowContext(ctx, `SELECT email FROM `+r.usersTable+` WHERE status='active' AND role='admin' AND deleted_at IS NULL ORDER BY id LIMIT 1`).Scan(&email)
	if errors.Is(err, sql.ErrNoRows) {
		return "", service.ErrPlatformIdentity
	}
	if err != nil {
		return "", infraerrors.ServiceUnavailable("PLATFORM_UNAVAILABLE", "Cannot read platform administrator").WithCause(err)
	}
	return email, nil
}
