import { pool } from '../../../lib/postgres/connection.js';
import {
  generateToken,
  generateRefreshToken,
  verifyToken,
  verifyRefreshToken,
  TOKEN_TYPES
} from '../../../lib/util/jwt.js';
import { buildAdminUserPayload } from './buildAdminUserPayload.js';
import {
  hashAdminTokenIdentifier
} from './issueAdminTokens.js';
import type {
  AdminTokenPair
} from './issueAdminTokens.js';

export async function rotateAdminRefreshToken(
  refreshToken: string
): Promise<AdminTokenPair | null> {
  if (
    typeof refreshToken !== 'string' ||
    refreshToken.length === 0 ||
    refreshToken.length > 16384
  ) {
    return null;
  }

  let decoded;
  let tokenHash: string;

  try {
    decoded = verifyRefreshToken(
      refreshToken,
      TOKEN_TYPES.ADMIN
    );

    if (
      typeof decoded.sid !== 'string' ||
      typeof decoded.jti !== 'string'
    ) {
      return null;
    }

    hashAdminTokenIdentifier(decoded.sid);

    tokenHash = hashAdminTokenIdentifier(
      decoded.jti
    );
  } catch {
    return null;
  }

  const familyId = decoded.sid;
  const adminId = decoded.user?.admin_user_id;
  const adminUuid = decoded.user?.uuid;

  if (
    typeof adminId !== 'number' ||
    !Number.isSafeInteger(adminId) ||
    adminId <= 0 ||
    typeof adminUuid !== 'string' ||
    adminUuid.length === 0
  ) {
    return null;
  }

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

    // Lock admin before family for consistent lock order.
    const adminResult = await client.query(
      `SELECT *
       FROM admin_user
       WHERE admin_user_id = $1
         AND uuid = $2
       FOR SHARE`,
      [adminId, adminUuid]
    );

    const familyResult = await client.query(
      `SELECT *,
         floor(extract(epoch FROM expires_at))::bigint
           AS expiry_seconds,
         expires_at > clock_timestamp() AS active
       FROM admin_token_family
       WHERE family_id = $1
         AND admin_user_id = $2
         AND admin_uuid = $3
       FOR UPDATE`,
      [familyId, adminId, adminUuid]
    );

    const family = familyResult.rows[0];

    if (
      !family ||
      family.revoked_at !== null ||
      family.active !== true
    ) {
      await client.query('ROLLBACK');
      transactionOpen = false;
      return null;
    }

    const tokenResult = await client.query(
      `SELECT *,
         expires_at > clock_timestamp() AS active
       FROM admin_refresh_token
       WHERE token_hash = $1
         AND family_id = $2
       FOR UPDATE`,
      [tokenHash, familyId]
    );

    const registered = tokenResult.rows[0];

    if (!registered) {
      await client.query('ROLLBACK');
      transactionOpen = false;
      return null;
    }

    // Reuse of a consumed token revokes its family.
    if (registered.consumed_at !== null) {
      await client.query(
        `UPDATE admin_token_family
         SET revoked_at = clock_timestamp(),
             revoke_reason = 'replay'
         WHERE family_id = $1
           AND revoked_at IS NULL`,
        [familyId]
      );

      await client.query('COMMIT');
      transactionOpen = false;
      return null;
    }

    const admin = adminResult.rows[0];

    if (!admin || Number(admin.status) !== 1) {
      await client.query(
        `UPDATE admin_token_family
         SET revoked_at = clock_timestamp(),
             revoke_reason = 'account_disabled'
         WHERE family_id = $1
           AND revoked_at IS NULL`,
        [familyId]
      );

      await client.query('COMMIT');
      transactionOpen = false;
      return null;
    }

    if (registered.active !== true) {
      await client.query('ROLLBACK');
      transactionOpen = false;
      return null;
    }

    const familyExpiry = Number(
      family.expiry_seconds
    );

    const remainingSeconds =
      familyExpiry - Math.floor(Date.now() / 1000);

    if (
      !Number.isSafeInteger(familyExpiry) ||
      remainingSeconds <= 1
    ) {
      await client.query('ROLLBACK');
      transactionOpen = false;
      return null;
    }

    const safeUser = buildAdminUserPayload(admin);

    const nextRefreshToken = generateRefreshToken(
      { user: safeUser },
      TOKEN_TYPES.ADMIN,
      familyId,
      familyExpiry
    );

    const nextRefresh = verifyRefreshToken(
      nextRefreshToken,
      TOKEN_TYPES.ADMIN
    );

    if (
      nextRefresh.sid !== familyId ||
      typeof nextRefresh.jti !== 'string' ||
      nextRefresh.jti === decoded.jti ||
      !Number.isSafeInteger(nextRefresh.iat) ||
      !Number.isSafeInteger(nextRefresh.exp)
    ) {
      throw new Error('Invalid rotated refresh token');
    }

    const nextHash = hashAdminTokenIdentifier(
      nextRefresh.jti
    );

    // Registry expiry never extends the family lifetime.
    const nextExpiry = nextRefresh.exp;

    if (nextExpiry > familyExpiry) {
      throw new Error('Refresh token exceeds family expiry');
    }

    if (nextExpiry <= nextRefresh.iat) {
      await client.query('ROLLBACK');
      transactionOpen = false;
      return null;
    }

    const configuredAccess = Number(
      process.env.JWT_ADMIN_TOKEN_EXPIRY || 900
    );

    if (
      !Number.isSafeInteger(configuredAccess) ||
      configuredAccess <= 0
    ) {
      throw new Error('Invalid access token expiry');
    }

    const nextAccessToken = generateToken(
      { user: safeUser },
      TOKEN_TYPES.ADMIN,
      Math.min(
        configuredAccess,
        remainingSeconds - 1
      ),
      familyId
    );

    const nextAccess = verifyToken(
      nextAccessToken,
      TOKEN_TYPES.ADMIN
    );

    if (
      nextAccess.sid !== familyId ||
      typeof nextAccess.jti !== 'string' ||
      nextAccess.jti === nextRefresh.jti ||
      nextAccess.exp > familyExpiry
    ) {
      throw new Error('Invalid rotated access token');
    }

    hashAdminTokenIdentifier(nextAccess.jti);

    const consumed = await client.query(
      `WITH stamp AS MATERIALIZED (
         SELECT clock_timestamp() AS consumed_time
       )
       UPDATE admin_refresh_token
       SET consumed_at = stamp.consumed_time
       FROM stamp
       WHERE token_hash = $1
         AND family_id = $2
         AND consumed_at IS NULL
         AND expires_at > stamp.consumed_time`,
      [tokenHash, familyId]
    );

    if (consumed.rowCount !== 1) {
      await client.query('ROLLBACK');
      transactionOpen = false;
      return null;
    }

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
        nextHash,
        familyId,
        nextRefresh.iat,
        nextExpiry
      ]
    );

    await client.query('COMMIT');
    transactionOpen = false;

    return {
      accessToken: nextAccessToken,
      refreshToken: nextRefreshToken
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
