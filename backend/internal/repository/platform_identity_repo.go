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
	db         *sql.DB
	sessions   service.RefreshTokenStore
	usersTable string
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
	return &platformIdentityRepository{db: db, sessions: sessions, usersTable: pq.QuoteIdentifier(cfg.Database.Schema) + ".users"}, nil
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

// RequireBusinessUser 不存在/未绑定 → 401；已软删 → 401；停用 → 403。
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

// StoreSnapshot 落地平台明确答复：role/status 以快照为准；缺 access 即停用并撤销全部会话。
func (r *platformIdentityRepository) StoreSnapshot(ctx context.Context, userID uuid.UUID, snapshot *service.PermissionSnapshot) (*service.SupabaseIdentity, error) {
	if snapshot == nil {
		return nil, fmt.Errorf("snapshot is required")
	}
	status := service.StatusActive
	if !snapshot.Access {
		status = service.StatusDisabled
	}
	role := service.RoleUser
	if snapshot.Admin {
		role = service.RoleAdmin
	}
	var businessID int64
	err := r.db.QueryRowContext(ctx, `UPDATE `+r.usersTable+`
		SET role=$2, status=$3, permission_version=now()
		WHERE supabase_user_id=$1 AND deleted_at IS NULL RETURNING id`, userID, role, status).Scan(&businessID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, service.ErrPlatformIdentity
	}
	if err != nil {
		return nil, infraerrors.ServiceUnavailable("PLATFORM_UNAVAILABLE", "Cannot store platform permission snapshot").WithCause(err)
	}
	if !snapshot.Access && r.sessions != nil {
		_ = r.sessions.RevokeUser(ctx, businessID)
	}
	return r.GetUser(ctx, userID)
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
