-- sub2api 自主会话与平台对接（SPEC §9）。
-- 平台只经 OIDC 提供身份、下发角色权限、并以兑换单号入账；计费仍完全在本地。

-- 本地登录会话：refresh token 只存哈希，按 family 撤销；access token 不落库。
CREATE TABLE refresh_tokens (
    token_hash   TEXT PRIMARY KEY,
    user_id      BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    family_id    TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at   TIMESTAMPTZ NOT NULL,
    revoked_at   TIMESTAMPTZ
);
CREATE INDEX idx_refresh_tokens_user ON refresh_tokens (user_id);
CREATE INDEX idx_refresh_tokens_family ON refresh_tokens (family_id);

-- 平台积分兑换入账回执：兑换单号是两侧共用的幂等键，重复投递不重复入账。
CREATE TABLE credit_transfer_receipts (
    transfer_id  UUID PRIMARY KEY,
    user_id      BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    amount       NUMERIC(20,8) NOT NULL CHECK (amount > 0),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_credit_transfer_receipts_user ON credit_transfer_receipts (user_id);

-- 平台权限快照版本：会话与 key 的鉴权缓存据此判断是否需要向平台复核。
ALTER TABLE users ADD COLUMN permission_version TIMESTAMPTZ;

-- 本地身份凭据已全部移除：不再保存任何密码/TOTP 材料。
ALTER TABLE users DROP COLUMN IF EXISTS password_hash;
ALTER TABLE users DROP COLUMN IF EXISTS totp_secret_encrypted;
ALTER TABLE users DROP COLUMN IF EXISTS totp_enabled;
ALTER TABLE users DROP COLUMN IF EXISTS totp_enabled_at;
