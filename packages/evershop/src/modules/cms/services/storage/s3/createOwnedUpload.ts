import {
  createSecureImageUpload
} from './secureImageUpload.js';

import type {
  SecureUploadRequest
} from './secureImageUpload.js';

import {
  saveUploadOwnership
} from './uploadOwnership.js';

import type {
  UploadOwner
} from './uploadOwnership.js';

export async function createOwnedUpload(
  owner: UploadOwner,
  input: SecureUploadRequest
) {
  if (
    !Number.isSafeInteger(owner.adminUserId) ||
    owner.adminUserId <= 0 ||
    typeof owner.adminUuid !== 'string' ||
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(
      owner.adminUuid
    )
  ) {
    throw new Error('Invalid upload owner');
  }

  const startedAt = Date.now();

  const upload = await createSecureImageUpload(input);

  const expiresAt = new Date(
    startedAt + upload.expiresIn * 1000
  );

  if (expiresAt.getTime() <= Date.now()) {
    throw new Error('Upload authorization expired');
  }

  // Persist ownership before returning the signed URL.
  await saveUploadOwnership(owner, {
    uploadId: upload.uploadId,
    key: upload.key,
    expectedSize: upload.expectedSize,
    contentType: input.contentType,
    checksumSHA256: input.checksumSHA256,
    expiresAt
  });

  if (expiresAt.getTime() <= Date.now()) {
    throw new Error('Upload authorization expired');
  }

  return {
    ...upload,
    expiresAt: expiresAt.toISOString(),
    status: 'PENDING_UPLOAD'
  };
}
