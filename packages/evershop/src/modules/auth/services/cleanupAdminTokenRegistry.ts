import { pool } from '../../../lib/postgres/connection.js';

export const TOKEN_REGISTRY_RETENTION_HOURS = 168;
export const TOKEN_REGISTRY_CLEANUP_BATCH_SIZE = 10000;

const CLEANUP_LOCK_KEY =
  'internship:evershop:admin-token-registry-cleanup:v1';

export interface TokenRegistryCleanupResult {
  skipped: boolean;
  deleted: number;
}

export async function cleanupAdminTokenRegistry():
  Promise<TokenRegistryCleanupResult> {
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
        SELECT family_id
        FROM admin_token_family
        WHERE expires_at <
          CURRENT_TIMESTAMP -
          ($1::int * INTERVAL '1 hour')
        ORDER BY expires_at, family_id
        LIMIT $2
        FOR UPDATE SKIP LOCKED
      )
      DELETE FROM admin_token_family AS family
      USING expired
      WHERE family.family_id = expired.family_id
        AND family.expires_at <
          CURRENT_TIMESTAMP -
          ($1::int * INTERVAL '1 hour')
    `, [
      TOKEN_REGISTRY_RETENTION_HOURS,
      TOKEN_REGISTRY_CLEANUP_BATCH_SIZE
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
