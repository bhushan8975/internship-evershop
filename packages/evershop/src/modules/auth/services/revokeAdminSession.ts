import { createHash } from 'node:crypto';
import { pool } from '../../../lib/postgres/connection.js';

export async function revokeAdminSession(
  adminId: number,
  adminUuid: string,
  sessionId: string
): Promise<number> {
  if (
    !Number.isSafeInteger(adminId) ||
    adminId <= 0 ||
    typeof adminUuid !== 'string' ||
    !/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(adminUuid) ||
    typeof sessionId !== 'string' ||
    sessionId.length === 0 ||
    sessionId.length > 512
  ) {
    throw new Error('Invalid admin session identity');
  }

  const sessionHash = createHash('sha256')
    .update(sessionId)
    .digest('hex');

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

    const admin = await client.query(
      `SELECT admin_user_id
       FROM admin_user
       WHERE admin_user_id = $1
         AND uuid = $2
       FOR UPDATE`,
      [adminId, adminUuid]
    );

    if (admin.rowCount !== 1) {
      throw new Error('Invalid admin identity');
    }

    await client.query(
      `SELECT pg_advisory_xact_lock(
         hashtextextended(
           'internship:admin-session:' || $1,
           0
         )
       )`,
      [sessionHash]
    );

    const session = await client.query(
      `SELECT sess->>'userID' AS owner_id
       FROM session
       WHERE sid = $1
       FOR UPDATE`,
      [sessionId]
    );

    if (
      session.rowCount === 1 &&
      session.rows[0].owner_id !== String(adminId)
    ) {
      throw new Error('Invalid session owner');
    }

    await client.query(
      `INSERT INTO admin_revoked_session (
         session_hash
       )
       VALUES ($1)
       ON CONFLICT (session_hash) DO NOTHING`,
      [sessionHash]
    );

    const revoked = await client.query(
      `UPDATE admin_token_family
       SET revoked_at = GREATEST(
             clock_timestamp(),
             created_at
           ),
           revoke_reason = 'logout'
       WHERE admin_user_id = $1
         AND admin_uuid = $2
         AND session_hash = $3
         AND revoked_at IS NULL`,
      [adminId, adminUuid, sessionHash]
    );

    await client.query(
      `DELETE FROM session
       WHERE sid = $1
         AND sess->>'userID' = $2`,
      [sessionId, String(adminId)]
    );

    await client.query('COMMIT');
    transactionOpen = false;

    return revoked.rowCount ?? 0;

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
