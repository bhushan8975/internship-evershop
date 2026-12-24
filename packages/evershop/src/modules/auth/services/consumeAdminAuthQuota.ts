import { createHash } from 'node:crypto';
import { pool } from '../../../lib/postgres/connection.js';

export const ADMIN_AUTH_LIMIT = 8;
export const ADMIN_AUTH_WINDOW_SECONDS = 900;

export type AdminAuthScope = 'credential' | 'refresh';

export async function consumeAdminAuthQuota(
  scope: AdminAuthScope,
  subject: string
): Promise<boolean> {
  if (
    (scope !== 'credential' && scope !== 'refresh') ||
    typeof subject !== 'string' ||
    subject.length === 0 ||
    subject.length > 512
  ) {
    throw new Error('Invalid authentication quota subject');
  }

  const subjectHash = createHash('sha256')
    .update(subject, 'utf8')
    .digest('hex');

  const result = await pool.query(
    `INSERT INTO admin_auth_rate_limit AS quota (
      scope,
      subject_hash,
      window_start,
      request_count
    )
    VALUES ($1, $2, CURRENT_TIMESTAMP, 1)
    ON CONFLICT (scope, subject_hash)
    DO UPDATE SET
      window_start = CASE
        WHEN quota.window_start <=
          CURRENT_TIMESTAMP - INTERVAL '900 seconds'
        THEN CURRENT_TIMESTAMP
        ELSE quota.window_start
      END,
      request_count = CASE
        WHEN quota.window_start <=
          CURRENT_TIMESTAMP - INTERVAL '900 seconds'
        THEN 1
        ELSE quota.request_count + 1
      END
    WHERE quota.window_start <=
      CURRENT_TIMESTAMP - INTERVAL '900 seconds'
      OR quota.request_count < 8
    RETURNING request_count`,
    [scope, subjectHash]
  );

  return result.rowCount === 1;
}
