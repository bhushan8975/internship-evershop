import { pool } from '../../../lib/postgres/connection.js';
import {
  verifyToken,
  TOKEN_TYPES
} from '../../../lib/util/jwt.js';
import {
  hashAdminTokenIdentifier
} from './issueAdminTokens.js';
import {
  buildAdminUserPayload
} from './buildAdminUserPayload.js';
import type {
  CurrentUser
} from '../../../types/request.js';

export async function validateAdminAccessToken(
  token: string
): Promise<CurrentUser | null> {
  if (
    typeof token !== 'string' ||
    token.length === 0 ||
    token.length > 16384
  ) {
    return null;
  }

  let decoded;

  try {
    decoded = verifyToken(
      token,
      TOKEN_TYPES.ADMIN
    );

    if (
      typeof decoded.sid !== 'string' ||
      typeof decoded.jti !== 'string'
    ) {
      return null;
    }

    hashAdminTokenIdentifier(decoded.sid);
    hashAdminTokenIdentifier(decoded.jti);

    if (
      !Number.isSafeInteger(decoded.iat) ||
      !Number.isSafeInteger(decoded.exp) ||
      decoded.exp <= decoded.iat
    ) {
      return null;
    }
  } catch {
    return null;
  }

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

  const result = await pool.query(
    `SELECT a.*
     FROM admin_user AS a
     INNER JOIN admin_token_family AS f
       ON f.admin_user_id = a.admin_user_id
       AND f.admin_uuid = a.uuid
     WHERE a.admin_user_id = $1
       AND a.uuid = $2
       AND a.status = TRUE
       AND f.family_id = $3
       AND f.revoked_at IS NULL
       AND f.expires_at > clock_timestamp()
       AND to_timestamp($4) <= f.expires_at
       AND to_timestamp($4) > clock_timestamp()
       AND to_timestamp($5) >= f.created_at`,
    [
      adminId,
      adminUuid,
      decoded.sid,
      decoded.exp,
      decoded.iat
    ]
  );

  if (result.rowCount !== 1) {
    return null;
  }

  return buildAdminUserPayload(
    result.rows[0]
  );
}
