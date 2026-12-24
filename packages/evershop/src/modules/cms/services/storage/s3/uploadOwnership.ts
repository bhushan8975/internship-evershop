import { pool } from '../../../../../lib/postgres/connection.js';

export interface UploadOwner {
  adminUserId: number;
  adminUuid: string;
}

export interface UploadRecord {
  uploadId: string;
  key: string;
  expectedSize: number;
  contentType: string;
  checksumSHA256: string;
  expiresAt: Date;
}

export async function saveUploadOwnership(
  owner: UploadOwner,
  upload: UploadRecord
): Promise<void> {
  await pool.query(
    `INSERT INTO secure_image_upload (
      upload_id,
      admin_user_id,
      admin_uuid,
      object_key,
      expected_size,
      content_type,
      checksum_sha256,
      expires_at,
      status
    ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'PENDING_UPLOAD')`,
    [
      upload.uploadId,
      owner.adminUserId,
      owner.adminUuid,
      upload.key,
      upload.expectedSize,
      upload.contentType,
      upload.checksumSHA256,
      upload.expiresAt
    ]
  );
}

export async function getOwnedUpload(
  owner: UploadOwner,
  uploadId: string
) {
  const result = await pool.query(
    `SELECT *
     FROM secure_image_upload
     WHERE upload_id = $1
       AND admin_user_id = $2
       AND admin_uuid = $3`,
    [
      uploadId,
      owner.adminUserId,
      owner.adminUuid
    ]
  );

  return result.rows[0] || null;
}

export async function bindUploadVersion(
  owner: UploadOwner,
  uploadId: string,
  versionId: string
): Promise<boolean> {
  if (
    typeof versionId !== 'string' ||
    !versionId.trim() ||
    versionId === 'null' ||
    versionId.length > 1024
  ) {
    throw new Error('Invalid object version');
  }

  const result = await pool.query(
    `UPDATE secure_image_upload
     SET object_version_id = $4,
         status = 'PENDING_SCAN',
         updated_at = CURRENT_TIMESTAMP
     WHERE upload_id = $1
       AND admin_user_id = $2
       AND admin_uuid = $3
       AND status = 'PENDING_UPLOAD'
       AND object_version_id IS NULL
       AND expires_at > CURRENT_TIMESTAMP
     RETURNING upload_id`,
    [
      uploadId,
      owner.adminUserId,
      owner.adminUuid,
      versionId
    ]
  );

  return result.rowCount === 1;
}
