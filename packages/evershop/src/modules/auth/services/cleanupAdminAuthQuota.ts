import { pool } from '../../../lib/postgres/connection.js';

export const AUTH_QUOTA_RETENTION_HOURS = 24;
export const AUTH_QUOTA_CLEANUP_BATCH_SIZE = 10000;

const CLEANUP_LOCK_KEY =
  'internship:evershop:admin-auth-quota-cleanup:v1';

export interface AuthQuotaCleanupResult {
  skipped: boolean;
  deleted: number;
}

export async function cleanupAdminAuthQuota():
  Promise<AuthQuotaCleanupResult> {
  const client = await pool.connect();
  let transactionOpen = false;
  let discardClient = false;

  try {
    await client.query('BEGIN');
    transactionOpen = true;

    await client.query(
      "SET LOCAL lock_timeout = '5s'"
    );

    await client.query(
      "SET LOCAL statement_timeout = '30s'"
    );

    const lock = await client.query<{ ok: boolean }>(
      'SELECT pg_try_advisory_xact_lock(hashtext($1)) AS ok',
      [CLEANUP_LOCK_KEY]
    );

    if (lock.rows[0]?.ok !== true) {
      await client.query('ROLLBACK');
      transactionOpen = false;

      return {
        skipped: true,
        deleted: 0
      };
    }

    const result = await client.query(`
      WITH expired AS (
        SELECT scope, subject_hash
        FROM admin_auth_rate_limit
        WHERE window_start <
          CURRENT_TIMESTAMP -
          ($1::int * INTERVAL '1 hour')
        ORDER BY window_start, scope, subject_hash
        LIMIT $2
        FOR UPDATE SKIP LOCKED
      )
      DELETE FROM admin_auth_rate_limit AS quota
      USING expired
      WHERE quota.scope = expired.scope
        AND quota.subject_hash = expired.subject_hash
        AND quota.window_start <
          CURRENT_TIMESTAMP -
          ($1::int * INTERVAL '1 hour')
    `, [
      AUTH_QUOTA_RETENTION_HOURS,
      AUTH_QUOTA_CLEANUP_BATCH_SIZE
    ]);

    await client.query('COMMIT');
    transactionOpen = false;

    return {
      skipped: false,
      deleted: result.rowCount ?? 0
    };

  } catch (error) {
    if (transactionOpen) {
      try {
        await client.query('ROLLBACK');
      } catch {
        discardClient = true;
      }
    }

    throw error;

  } finally {
    client.release(discardClient);
  }
}
