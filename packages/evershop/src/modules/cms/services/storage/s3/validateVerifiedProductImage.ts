import type { PoolClient } from 'pg';
import type { UploadOwner } from './uploadOwnership.js';

const IMAGE_ORIGIN =
  'https://d9a8izu6rtttm.cloudfront.net';

const VERIFIED_KEY =
  /^products\/verified\/[a-f0-9]{64}\.(png|jpg)$/;

export function normalizeVerifiedProductImage(
  value: unknown
): string | null {
  if (
    typeof value !== 'string' ||
    value.length > 512 ||
    value !== value.trim()
  ) {
    return null;
  }

  let key = value;

  if (value.startsWith(`${IMAGE_ORIGIN}/`)) {
    key = value.slice(IMAGE_ORIGIN.length + 1);
  } else if (value.startsWith('/')) {
    key = value.slice(1);
  }

  return VERIFIED_KEY.test(key) ? key : null;
}

export async function validateVerifiedProductImage(
  connection: PoolClient,
  owner: UploadOwner,
  value: unknown
): Promise<string> {
  const key = normalizeVerifiedProductImage(value);

  if (
    !key ||
    !owner ||
    !Number.isSafeInteger(owner.adminUserId) ||
    owner.adminUserId <= 0 ||
    typeof owner.adminUuid !== 'string' ||
    !/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(
      owner.adminUuid
    )
  ) {
    throw new Error('Product image is not verified');
  }

  const result = await connection.query(
    `SELECT upload_id
       FROM secure_image_upload
      WHERE admin_user_id = $1
        AND admin_uuid = $2
        AND verified_key = $3
        AND status = 'VERIFIED'
        AND object_version_id IS NOT NULL
        AND object_version_id <> ''
        AND object_version_id <> 'null'
        AND content_type = $4
        AND checksum_sha256 = $5
      LIMIT 1`,
    [
      owner.adminUserId,
      owner.adminUuid,
      key,
      key.endsWith('.png') ? 'image/png' : 'image/jpeg',
      Buffer.from(
        key.split('/').pop()!.split('.')[0],
        'hex'
      ).toString('base64')
    ]
  );

  if (result.rowCount !== 1) {
    throw new Error('Product image is not verified');
  }

  return key;
}
