import {
  getVerifiedImageUrl
} from '../../services/storage/s3/getVerifiedImageUrl.js';

import type { EvershopRequest } from '../../../../types/request.js';

import {
  authorizeSecureUpload
} from '../../services/storage/s3/secureUploadRequestGuard.js';

import {
  consumeUploadQuota
} from '../../services/storage/s3/uploadRateLimit.js';

import {
  refreshOwnedUploadStatus
} from '../../services/storage/s3/updateUploadScanStatus.js';

export default async (
  request: EvershopRequest,
  response
) => {
  response.setHeader('Cache-Control', 'no-store');

  const fail = (status: number, message: string) =>
    response.status(status).json({
      error: { status, message }
    });

  if (process.env.SECURE_UPLOAD_ENABLED !== 'true') {
    return fail(503, 'Secure upload is not enabled');
  }

  try {
    const owner = await authorizeSecureUpload(request);

    if (!owner) {
      return fail(403, 'Forbidden');
    }

    if (!(await consumeUploadQuota(owner))) {
      response.setHeader('Retry-After', '60');
      return fail(429, 'Upload rate limit exceeded');
    }

    const uploadId = request.params.uploadId;

    if (
      typeof uploadId !== 'string' ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(uploadId)
    ) {
      return fail(400, 'Invalid upload ID');
    }

    const status = await refreshOwnedUploadStatus(
      owner,
      uploadId
    );

    if (status === 'NOT_FOUND') {
      return fail(404, 'Upload not found');
    }

    if (status === 'UNAVAILABLE' || status === 'ERROR') {
      response.setHeader('Retry-After', '15');
      return fail(503, 'Scan status unavailable');
    }

    const permitted = [
      'PENDING_UPLOAD',
      'PENDING_SCAN',
      'VERIFIED',
      'INFECTED',
      'REJECTED',
      'EXPIRED'
    ];

    if (!permitted.includes(status)) {
      return fail(503, 'Scan status unavailable');
    }

    const pending =
      status === 'PENDING_UPLOAD' ||
      status === 'PENDING_SCAN';

    if (pending) {
      response.setHeader('Retry-After', '15');
    }

    if (status === 'VERIFIED') {
      const imageUrl = await getVerifiedImageUrl(
        owner,
        uploadId
      );

      if (!imageUrl) {
        return fail(503, 'Verified image unavailable');
      }

      return response.status(200).json({
        data: {
          uploadId,
          status,
          imageUrl
        }
      });
    }

    return response.status(pending ? 202 : 200).json({
      data: {
        uploadId,
        status
      }
    });

  } catch {
    return fail(503, 'Scan status unavailable');
  }
};
