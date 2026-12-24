import { execute } from '@evershop/postgres-query-builder';
import type { PoolClient } from 'pg';

export default async (
  connection: PoolClient
): Promise<void> => {
  await execute(
    connection,
    `CREATE TABLE "secure_upload_rate_limit" (
      "admin_uuid" UUID PRIMARY KEY,
      "window_start" TIMESTAMPTZ NOT NULL,
      "request_count" INT NOT NULL,
      CONSTRAINT "SECURE_UPLOAD_RATE_COUNT_CHECK"
        CHECK ("request_count" BETWEEN 1 AND 10)
    )`
  );
};
