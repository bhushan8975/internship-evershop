import type { PoolClient } from 'pg';

export default async (connection: PoolClient) => {
  await connection.query(`
    CREATE TABLE IF NOT EXISTS admin_token_family (
      family_id UUID PRIMARY KEY,
      admin_user_id INTEGER NOT NULL,
      admin_uuid UUID NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
      expires_at TIMESTAMPTZ NOT NULL,
      revoked_at TIMESTAMPTZ,
      revoke_reason VARCHAR(32),

      CONSTRAINT admin_token_family_expiry_valid
        CHECK (expires_at > created_at),

      CONSTRAINT admin_token_family_revocation_valid
        CHECK (
          (revoked_at IS NULL AND revoke_reason IS NULL)
          OR
          (revoked_at IS NOT NULL AND revoke_reason IS NOT NULL)
        ),

      CONSTRAINT admin_token_family_reason_valid
        CHECK (
          revoke_reason IS NULL
          OR revoke_reason IN (
            'replay',
            'logout',
            'account_disabled',
            'password_changed',
            'manual'
          )
        ),

      CONSTRAINT admin_token_family_revoked_time_valid
        CHECK (
          revoked_at IS NULL
          OR revoked_at >= created_at
        )
    )
  `);

  await connection.query(`
    CREATE TABLE IF NOT EXISTS admin_refresh_token (
      token_hash CHAR(64) PRIMARY KEY,

      family_id UUID NOT NULL
        REFERENCES admin_token_family(family_id)
        ON DELETE CASCADE,

      issued_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
      expires_at TIMESTAMPTZ NOT NULL,
      consumed_at TIMESTAMPTZ,

      CONSTRAINT admin_refresh_hash_valid
        CHECK (token_hash ~ '^[a-f0-9]{64}$'),

      CONSTRAINT admin_refresh_expiry_valid
        CHECK (expires_at > issued_at),

      CONSTRAINT admin_refresh_consumed_time_valid
        CHECK (
          consumed_at IS NULL
          OR (
            consumed_at >= issued_at
            AND consumed_at <= expires_at
          )
        )
    )
  `);

  await connection.query(`
    CREATE INDEX IF NOT EXISTS
      admin_token_family_admin_idx
    ON admin_token_family(admin_user_id, admin_uuid)
  `);

  await connection.query(`
    CREATE INDEX IF NOT EXISTS
      admin_token_family_expiry_idx
    ON admin_token_family(expires_at)
  `);

  await connection.query(`
    CREATE INDEX IF NOT EXISTS
      admin_refresh_token_family_idx
    ON admin_refresh_token(family_id)
  `);

  await connection.query(`
    CREATE INDEX IF NOT EXISTS
      admin_refresh_token_expiry_idx
    ON admin_refresh_token(expires_at)
  `);

  await connection.query(`
    CREATE UNIQUE INDEX IF NOT EXISTS
      admin_refresh_one_unused_per_family_idx
    ON admin_refresh_token(family_id)
    WHERE consumed_at IS NULL
  `);
};
