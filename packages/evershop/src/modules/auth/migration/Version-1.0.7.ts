import type { PoolClient } from 'pg';

export default async (connection: PoolClient) => {
  await connection.query(`
    CREATE TABLE IF NOT EXISTS admin_revoked_session (
      session_hash CHAR(64) PRIMARY KEY,
      revoked_at TIMESTAMPTZ NOT NULL
        DEFAULT clock_timestamp(),
      CONSTRAINT admin_revoked_session_hash_valid
        CHECK (session_hash ~ '^[a-f0-9]{64}$')
    )
  `);

  await connection.query(`
    CREATE INDEX IF NOT EXISTS
      admin_revoked_session_time_idx
    ON admin_revoked_session (revoked_at)
  `);

  await connection.query(`
    CREATE OR REPLACE FUNCTION
      prevent_revoked_admin_session_write()
    RETURNS trigger
    LANGUAGE plpgsql
    AS $function$
    DECLARE
      sid_hash TEXT;
    BEGIN
      sid_hash := encode(
        sha256(convert_to(NEW.sid, 'UTF8')),
        'hex'
      );

      PERFORM pg_advisory_xact_lock(
        hashtextextended(
          'internship:admin-session:' || sid_hash,
          0
        )
      );

      IF EXISTS (
        SELECT 1
        FROM admin_revoked_session
        WHERE session_hash = sid_hash
      ) THEN
        RETURN NULL;
      END IF;

      RETURN NEW;
    END;
    $function$
  `);

  await connection.query(`
    DROP TRIGGER IF EXISTS
      prevent_revoked_admin_session_write_trigger
    ON session
  `);

  await connection.query(`
    CREATE TRIGGER
      prevent_revoked_admin_session_write_trigger
    BEFORE INSERT OR UPDATE ON session
    FOR EACH ROW
    EXECUTE FUNCTION
      prevent_revoked_admin_session_write()
  `);
};
