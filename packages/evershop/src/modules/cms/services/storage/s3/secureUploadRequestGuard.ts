import { pool } from '../../../../../lib/postgres/connection.js';
import type { EvershopRequest } from '../../../../../types/request.js';
import type { UploadOwner } from './uploadOwnership.js';

export async function authorizeSecureUpload(
  request: EvershopRequest
): Promise<UploadOwner | null> {
  const user = request.getCurrentUser();

  if (!user?.uuid) {
    return null;
  }

  // Explicit trusted HTTPS origin.
  // Never derive this from an untrusted Host header.
  const configuredOrigin =
    process.env.SECURE_UPLOAD_ADMIN_ORIGIN;

  if (!configuredOrigin) {
    return null;
  }

  let trustedOrigin: URL;

  try {
    trustedOrigin = new URL(configuredOrigin);
  } catch {
    return null;
  }

  if (
    trustedOrigin.protocol !== 'https:' ||
    configuredOrigin !== trustedOrigin.origin ||
    request.headers.origin !== trustedOrigin.origin
  ) {
    return null;
  }

  if (
    request.headers['x-secure-upload'] !== '1'
  ) {
    return null;
  }

  const contentType =
    request.headers['content-type']
      ?.split(';')[0]
      .trim()
      .toLowerCase();

  if (contentType !== 'application/json') {
    return null;
  }

  // Explicit upload administrator allowlist.
  // Missing configuration denies access.
  const allowedAdmins = (
    process.env.SECURE_UPLOAD_ADMIN_UUIDS || ''
  ).split(',').map(v => v.trim().toLowerCase())
    .filter(Boolean);

  if (!allowedAdmins.includes(user.uuid.toLowerCase())) {
    return null;
  }

  // Revalidate the current account in PostgreSQL.
  const result = await pool.query(
    `SELECT admin_user_id, uuid, email
     FROM admin_user
     WHERE uuid = $1
       AND status IS TRUE
     LIMIT 1`,
    [user.uuid]
  );

  const admin = result.rows[0];

  if (!admin) {
    return null;
  }

  const demoEmails = (
    process.env.DEMO_USER_EMAILS || ''
  ).split(',').map(v => v.trim().toLowerCase())
    .filter(Boolean);

  if (
    demoEmails.includes(
      String(admin.email).toLowerCase()
    )
  ) {
    return null;
  }

  return {
    adminUserId: admin.admin_user_id,
    adminUuid: admin.uuid
  };
}
