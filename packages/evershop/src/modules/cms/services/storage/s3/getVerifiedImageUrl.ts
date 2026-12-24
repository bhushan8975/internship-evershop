import {
  getOwnedUpload
} from './uploadOwnership.js';

import type { UploadOwner } from './uploadOwnership.js';

export async function getVerifiedImageUrl(
  owner: UploadOwner,
  uploadId: string
): Promise<string | null> {
  const upload = await getOwnedUpload(owner, uploadId);

  if (
    !upload ||
    upload.status !== 'VERIFIED' ||
    !upload.object_version_id ||
    !upload.verified_key
  ) {
    return null;
  }

  if (
    !['image/png', 'image/jpeg'].includes(upload.content_type) ||
    !/^[A-Za-z0-9+/]{43}=$/.test(upload.checksum_sha256)
  ) {
    return null;
  }

  const checksum = Buffer.from(
    upload.checksum_sha256,
    'base64'
  );

  if (
    checksum.length !== 32 ||
    checksum.toString('base64') !== upload.checksum_sha256
  ) {
    return null;
  }

  const digest = checksum.toString('hex');

  const extension =
    upload.content_type === 'image/png' ? 'png' : 'jpg';

  const expectedKey =
    `products/verified/${digest}.${extension}`;

  if (upload.verified_key !== expectedKey) {
    return null;
  }

  const configured = process.env.AWS_S3_BASE_URL;

  if (!configured) {
    return null;
  }

  try {
    const base = new URL(configured);

    if (
      base.protocol !== 'https:' ||
      base.hostname !== 'd9a8izu6rtttm.cloudfront.net' ||
      base.username ||
      base.password ||
      base.port ||
      base.pathname !== '/' ||
      base.search ||
      base.hash
    ) {
      return null;
    }

    return new URL(
      `/${expectedKey}`,
      base.origin
    ).toString();

  } catch {
    return null;
  }
}
