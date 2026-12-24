import {
  S3Client,
  HeadObjectCommand
} from '@aws-sdk/client-s3';

import {
  getOwnedUpload,
  bindUploadVersion
} from './uploadOwnership.js';

import type { UploadOwner } from './uploadOwnership.js';

export type VersionBindingResult =
  | 'BOUND'
  | 'NOT_FOUND'
  | 'CONFLICT'
  | 'REJECTED'
  | 'UNAVAILABLE';

export async function verifyAndBindUploadVersion(
  owner: UploadOwner,
  uploadId: string,
  versionId: string
): Promise<VersionBindingResult> {
  const bucket = process.env.AWS_BUCKET_NAME;
  const region = process.env.AWS_REGION;

  if (!bucket || !region) {
    return 'UNAVAILABLE';
  }

  if (
    typeof uploadId !== 'string' ||
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(uploadId) ||
    typeof versionId !== 'string' ||
    !versionId.trim() ||
    versionId === 'null' ||
    versionId.length > 1024
  ) {
    return 'REJECTED';
  }

  const client = new S3Client({ region });

  try {
    const upload = await getOwnedUpload(owner, uploadId);

    if (!upload) {
      return 'NOT_FOUND';
    }

    if (
      upload.status !== 'PENDING_UPLOAD' ||
      upload.object_version_id !== null
    ) {
      return 'CONFLICT';
    }

    const expiresAt = new Date(upload.expires_at).getTime();

    if (
      !Number.isFinite(expiresAt) ||
      expiresAt <= Date.now()
    ) {
      return 'REJECTED';
    }

    const extension =
      upload.content_type === 'image/png' ? 'png' : 'jpg';

    if (
      !['image/png', 'image/jpeg'].includes(upload.content_type) ||
      upload.object_key !==
        `uploads/evershop/${uploadId}.${extension}`
    ) {
      return 'REJECTED';
    }

    const object = await client.send(
      new HeadObjectCommand({
        Bucket: bucket,
        Key: upload.object_key,
        VersionId: versionId,
        ChecksumMode: 'ENABLED'
      })
    );

    if (
      object.VersionId !== versionId ||
      object.ContentLength !== upload.expected_size ||
      object.ContentType !== upload.content_type ||
      object.ChecksumSHA256 !== upload.checksum_sha256 ||
      object.ServerSideEncryption !== 'AES256' ||
      object.DeleteMarker === true
    ) {
      return 'REJECTED';
    }

    const bound = await bindUploadVersion(
      owner,
      uploadId,
      versionId
    );

    return bound ? 'BOUND' : 'CONFLICT';

  } catch {
    return 'UNAVAILABLE';
  } finally {
    client.destroy();
  }
}
