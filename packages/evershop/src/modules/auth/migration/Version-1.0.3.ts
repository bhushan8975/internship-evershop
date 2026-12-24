import type { PoolClient } from 'pg';

export default async (connection: PoolClient) => {
  await connection.query(`
    CREATE TABLE IF NOT EXISTS admin_auth_rate_limit (
      scope VARCHAR(32) NOT NULL,
      subject_hash CHAR(64) NOT NULL,
      window_start TIMESTAMPTZ NOT NULL,
      request_count INTEGER NOT NULL DEFAULT 1,
      PRIMARY KEY (scope, subject_hash),
      CONSTRAINT admin_auth_scope_valid
        CHECK (scope IN ('credential', 'refresh')),
      CONSTRAINT admin_auth_hash_valid
        CHECK (subject_hash ~ '^[a-f0-9]{64}$'),
      CONSTRAINT admin_auth_count_valid
        CHECK (request_count BETWEEN 1 AND 8)
    )
  `);

  await connection.query(`
    CREATE INDEX IF NOT EXISTS
      admin_auth_rate_limit_window_idx
    ON admin_auth_rate_limit (window_start)
  `);
};
