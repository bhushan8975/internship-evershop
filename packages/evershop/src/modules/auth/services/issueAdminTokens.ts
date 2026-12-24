import { createHash as hashSession } from 'node:crypto';
import { createHash, randomUUID } from 'node:crypto';
import { pool } from '../../../lib/postgres/connection.js';
import {
  generateToken,
  generateRefreshToken,
  verifyToken,
  verifyRefreshToken,
  TOKEN_TYPES
} from '../../../lib/util/jwt.js';
import type { CurrentUser } from '../../../types/request.js';
import { buildAdminUserPayload } from './buildAdminUserPayload.js';

export interface AdminTokenPair {
  accessToken: string;
  refreshToken: string;
}

export function hashAdminTokenIdentifier(
  identifier: string
): string {
  if (
    typeof identifier !== 'string' ||
    !/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i.test(
      identifier
    )
  ) {
    throw new Error('Invalid token identifier');
  }

  return createHash('sha256')
    .update(identifier)
    .digest('hex');
}

export async function issueAdminTokens(
  user: CurrentUser,
  sessionId?: string
): Promise<AdminTokenPair> {
  const adminId = user.admin_user_id;
  const adminUuid = user.uuid;

  if (
    typeof adminId !== 'number' ||
    !Number.isSafeInteger(adminId) ||
    adminId <= 0 ||
    typeof adminUuid !== 'string' ||
    adminUuid.length === 0
  ) {
    throw new Error('Invalid admin identity');
  }

  if (
    sessionId !== undefined &&
    (
      typeof sessionId !== 'string' ||
      sessionId.length === 0 ||
      sessionId.length > 512
    )
  ) {
    throw new Error('Invalid admin session');
  }

  const sessionHash =
    sessionId === undefined
      ? null
      : hashSession('sha256')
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

    const result = await client.query(
      `SELECT *
       FROM admin_user
       WHERE admin_user_id = $1
         AND uuid = $2
         AND status = TRUE
       FOR SHARE`,
      [adminId, adminUuid]
    );

    if (result.rowCount !== 1) {
      throw new Error('Invalid admin identity');
    }

    const safeUser = buildAdminUserPayload(
      result.rows[0]
    );

    if (sessionId !== undefined) {
      const activeSession = await client.query(
        `SELECT sid
         FROM session
         WHERE sid = $1
           AND expire > (clock_timestamp() AT TIME ZONE 'UTC')
           AND sess->>'userID' = $2
         FOR UPDATE`,
        [sessionId, String(adminId)]
      );

      if (activeSession.rowCount !== 1) {
        throw new Error('Invalid admin session');
      }
    }

    const familyId = randomUUID();

    const refreshToken = generateRefreshToken(
      { user: safeUser },
      TOKEN_TYPES.ADMIN,
      familyId
    );

    const refresh = verifyRefreshToken(
      refreshToken,
      TOKEN_TYPES.ADMIN
    );

    if (
      refresh.sid !== familyId ||
      typeof refresh.jti !== 'string' ||
      !Number.isSafeInteger(refresh.iat) ||
      !Number.isSafeInteger(refresh.exp) ||
      refresh.exp <= refresh.iat
    ) {
      throw new Error('Invalid generated refresh token');
    }

    const tokenHash = hashAdminTokenIdentifier(
      refresh.jti
    );

    const remainingSeconds =
      refresh.exp - Math.floor(Date.now() / 1000);

    if (remainingSeconds <= 0) {
      throw new Error('Invalid token family expiry');
    }

    const accessToken = generateToken(
      { user: safeUser },
      TOKEN_TYPES.ADMIN,
      undefined,
      familyId
    );

    const access = verifyToken(
      accessToken,
      TOKEN_TYPES.ADMIN
    );

    if (
      access.sid !== familyId ||
      typeof access.jti !== 'string' ||
      access.jti === refresh.jti ||
      !Number.isSafeInteger(access.exp)
    ) {
      throw new Error('Invalid generated access token');
    }

    hashAdminTokenIdentifier(access.jti);

    // The access token must not outlive its family.
    if (access.exp > refresh.exp) {
      throw new Error('Access token exceeds family expiry');
    }

    await client.query(
      `INSERT INTO admin_token_family (
         family_id,
         admin_user_id,
         admin_uuid,
         created_at,
         expires_at,
         session_hash
       )
       VALUES (
         $1, $2, $3,
         to_timestamp($4),
         to_timestamp($5),
         $6
       )`,
      [
        familyId,
        adminId,
        adminUuid,
        refresh.iat,
        refresh.exp,
        sessionHash
      ]
    );

    await client.query(
      `INSERT INTO admin_refresh_token (
         token_hash,
         family_id,
         issued_at,
         expires_at
       )
       VALUES (
         $1, $2,
         to_timestamp($3),
         to_timestamp($4)
       )`,
      [
        tokenHash,
        familyId,
        refresh.iat,
        refresh.exp
      ]
    );

    await client.query('COMMIT');
    transactionOpen = false;

    return {
      accessToken,
      refreshToken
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
