import { pool } from '../../../../../lib/postgres/connection.js';

import {
  getOwnedUpload
} from './uploadOwnership.js';

import type { UploadOwner } from './uploadOwnership.js';

import {
  inspectBoundUpload
} from './secureScanStatus.js';

export async function refreshOwnedUploadStatus(
  owner: UploadOwner,
  uploadId: string
): Promise<string> {
  if (
    typeof uploadId !== 'string' ||
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(uploadId)
  ) {
    return 'REJECTED';
  }

  const upload = await getOwnedUpload(owner, uploadId);

  if (!upload) {
    return 'NOT_FOUND';
  }

  if (upload.status !== 'PENDING_SCAN') {
    return upload.status;
  }

  if (!upload.object_version_id) {
    return 'UNAVAILABLE';
  }

  const result = await inspectBoundUpload({
    object_key: upload.object_key,
    object_version_id: upload.object_version_id,
    expected_size: upload.expected_size,
    content_type: upload.content_type,
    checksum_sha256: upload.checksum_sha256
  });

  if (result.status === 'PENDING_SCAN') {
    return 'PENDING_SCAN';
  }

  // Temporary AWS failures must not permanently
  // reject an otherwise valid upload.
  if (result.status === 'ERROR') {
    return 'UNAVAILABLE';
  }

  const verifiedKey =
    result.status === 'VERIFIED'
      ? result.verifiedKey
      : null;

  const updated = await pool.query(
    `UPDATE secure_image_upload
     SET status = $1,
         verified_key = $2,
         updated_at = CURRENT_TIMESTAMP
     WHERE upload_id = $3
       AND admin_user_id = $4
       AND admin_uuid = $5
       AND object_version_id = $6
       AND status = 'PENDING_SCAN'
     RETURNING status`,
    [
      result.status,
      verifiedKey,
      uploadId,
      owner.adminUserId,
      owner.adminUuid,
      upload.object_version_id
    ]
  );

  if (updated.rowCount === 1) {
    return updated.rows[0].status;
  }

  const current = await getOwnedUpload(owner, uploadId);

  return current?.status ?? 'NOT_FOUND';
}
