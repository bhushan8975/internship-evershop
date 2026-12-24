import { pool } from '../../../../../lib/postgres/connection.js';
import type { UploadOwner } from './uploadOwnership.js';

export async function consumeUploadQuota(
  owner: UploadOwner
): Promise<boolean> {
  const result = await pool.query(
    `INSERT INTO secure_upload_rate_limit AS quota (
      admin_uuid,
      window_start,
      request_count
    )
    VALUES ($1, CURRENT_TIMESTAMP, 1)
    ON CONFLICT (admin_uuid)
    DO UPDATE SET
      window_start = CASE
        WHEN quota.window_start <=
          CURRENT_TIMESTAMP - INTERVAL '60 seconds'
        THEN CURRENT_TIMESTAMP
        ELSE quota.window_start
      END,
      request_count = CASE
        WHEN quota.window_start <=
          CURRENT_TIMESTAMP - INTERVAL '60 seconds'
        THEN 1
        ELSE quota.request_count + 1
      END
    WHERE quota.window_start <=
      CURRENT_TIMESTAMP - INTERVAL '60 seconds'
      OR quota.request_count < 10
    RETURNING request_count`,
    [owner.adminUuid]
  );

  return result.rowCount === 1;
}
