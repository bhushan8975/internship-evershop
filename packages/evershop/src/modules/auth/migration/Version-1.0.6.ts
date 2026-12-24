import type { PoolClient } from 'pg';

export default async (connection: PoolClient) => {
  await connection.query(`
    ALTER TABLE admin_token_family
    ADD COLUMN IF NOT EXISTS session_hash CHAR(64)
  `);

  await connection.query(`
    DO $$
    BEGIN
      IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'admin_token_family_session_hash_valid'
          AND conrelid = 'admin_token_family'::regclass
      ) THEN
        ALTER TABLE admin_token_family
        ADD CONSTRAINT admin_token_family_session_hash_valid
        CHECK (
          session_hash IS NULL
          OR session_hash ~ '^[a-f0-9]{64}$'
        );
      END IF;
    END
    $$;
  `);

  await connection.query(`
    CREATE INDEX IF NOT EXISTS
      admin_token_family_session_active_idx
    ON admin_token_family (
      session_hash,
      admin_user_id,
      admin_uuid
    )
    WHERE session_hash IS NOT NULL
      AND revoked_at IS NULL
  `);
};
