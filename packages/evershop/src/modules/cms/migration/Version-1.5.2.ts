import { execute } from '@evershop/postgres-query-builder';
import type { PoolClient } from 'pg';

export default async (
  connection: PoolClient
): Promise<void> => {
  await execute(
    connection,
    `CREATE TABLE "secure_image_upload" (
      "upload_id" UUID PRIMARY KEY,
      "admin_user_id" INT NOT NULL,
      "admin_uuid" UUID NOT NULL,
      "object_key" VARCHAR(255) NOT NULL UNIQUE,
      "expected_size" INT NOT NULL,
      "content_type" VARCHAR(32) NOT NULL,
      "checksum_sha256" VARCHAR(44) NOT NULL,
      "object_version_id" TEXT DEFAULT NULL,
      "verified_key" VARCHAR(255) DEFAULT NULL,
      "status" VARCHAR(32) NOT NULL DEFAULT 'PENDING_UPLOAD',
      "expires_at" TIMESTAMPTZ NOT NULL,
      "created_at" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
      "updated_at" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

      CONSTRAINT "SECURE_UPLOAD_SIZE_CHECK"
        CHECK ("expected_size" BETWEEN 1 AND 10485760),

      CONSTRAINT "SECURE_UPLOAD_TYPE_CHECK"
        CHECK ("content_type" IN ('image/png', 'image/jpeg')),

      CONSTRAINT "SECURE_UPLOAD_PREFIX_CHECK"
        CHECK ("object_key" LIKE 'uploads/evershop/%'),

      CONSTRAINT "SECURE_UPLOAD_CHECKSUM_CHECK"
        CHECK ("checksum_sha256" ~ '^[A-Za-z0-9+/]{43}=$'),

      CONSTRAINT "SECURE_UPLOAD_STATUS_CHECK"
        CHECK ("status" IN (
          'PENDING_UPLOAD',
          'PENDING_SCAN',
          'VERIFIED',
          'INFECTED',
          'REJECTED',
          'EXPIRED',
          'ERROR'
        )),

      CONSTRAINT "SECURE_UPLOAD_EXPIRY_CHECK"
        CHECK ("expires_at" > "created_at"),

      CONSTRAINT "SECURE_UPLOAD_VERIFIED_CHECK"
        CHECK (
          (
            "status" = 'VERIFIED'
            AND "object_version_id" IS NOT NULL
            AND "verified_key" IS NOT NULL
            AND "verified_key" ~
              '^products/verified/[a-f0-9]{64}[.](png|jpg)$'
          )
          OR
          (
            "status" <> 'VERIFIED'
            AND "verified_key" IS NULL
          )
        )
    )`
  );

  await execute(
    connection,
    `CREATE INDEX "SECURE_UPLOAD_OWNER_IDX"
     ON "secure_image_upload"
     ("admin_uuid", "created_at" DESC)`
  );

  await execute(
    connection,
    `CREATE INDEX "SECURE_UPLOAD_STATUS_IDX"
     ON "secure_image_upload"
     ("status", "expires_at")`
  );
};
