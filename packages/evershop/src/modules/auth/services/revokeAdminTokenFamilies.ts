import { pool } from '../../../lib/postgres/connection.js';
import {
  hashAdminTokenIdentifier
} from './issueAdminTokens.js';

function validateAdminIdentity(
  adminId: number,
  adminUuid: string
): void {
  if (
    !Number.isSafeInteger(adminId) ||
    adminId <= 0 ||
    typeof adminUuid !== 'string' ||
    !/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(
      adminUuid
    )
  ) {
    throw new Error('Invalid admin identity');
  }
}

async function revokeFamilies(
  adminId: number,
  adminUuid: string,
  familyId?: string
): Promise<number> {
  validateAdminIdentity(adminId, adminUuid);

  if (familyId !== undefined) {
    hashAdminTokenIdentifier(familyId);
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

    // Serialize logout revocation with token issuance
    // and account mutation.
    const admin = await client.query(
      `SELECT admin_user_id
       FROM admin_user
       WHERE admin_user_id = $1
         AND uuid = $2
       FOR UPDATE`,
      [adminId, adminUuid]
    );

    if (admin.rowCount !== 1) {
      await client.query('ROLLBACK');
      transactionOpen = false;
      return 0;
    }

    const result = await client.query(
      `UPDATE admin_token_family
       SET revoked_at = GREATEST(
             clock_timestamp(),
             created_at
           ),
           revoke_reason = 'logout'
       WHERE admin_user_id = $1
         AND admin_uuid = $2
         AND revoked_at IS NULL
         AND expires_at > clock_timestamp()
         AND (
           $3::uuid IS NULL
           OR family_id = $3::uuid
         )`,
      [
        adminId,
        adminUuid,
        familyId ?? null
      ]
    );

    await client.query('COMMIT');
    transactionOpen = false;

    return result.rowCount ?? 0;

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

export async function revokeAdminTokenFamily(
  adminId: number,
  adminUuid: string,
  familyId: string
): Promise<number> {
  hashAdminTokenIdentifier(familyId);

  return revokeFamilies(
    adminId,
    adminUuid,
    familyId
  );
}

export async function revokeAllAdminTokenFamilies(
  adminId: number,
  adminUuid: string
): Promise<number> {
  return revokeFamilies(
    adminId,
    adminUuid
  );
}
