import type { EvershopRequest } from '../../../../types/request.js';

import {
  authorizeSecureUpload
} from '../../services/storage/s3/secureUploadRequestGuard.js';

import {
  consumeUploadQuota
} from '../../services/storage/s3/uploadRateLimit.js';

import {
  verifyAndBindUploadVersion
} from '../../services/storage/s3/verifyUploadVersion.js';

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
    const body = request.body;

    if (
      typeof uploadId !== 'string' ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(uploadId) ||
      !body ||
      typeof body !== 'object' ||
      Array.isArray(body) ||
      Object.keys(body).length !== 1 ||
      typeof body.versionId !== 'string' ||
      !body.versionId.trim() ||
      body.versionId === 'null' ||
      body.versionId.length > 1024
    ) {
      return fail(400, 'Invalid completion request');
    }

    const result = await verifyAndBindUploadVersion(
      owner,
      uploadId,
      body.versionId
    );

    switch (result) {
      case 'BOUND':
        return response.status(202).json({
          data: {
            uploadId,
            status: 'PENDING_SCAN'
          }
        });

      case 'NOT_FOUND':
        return fail(404, 'Upload not found');

      case 'CONFLICT':
        return fail(409, 'Upload cannot be completed');

      case 'REJECTED':
        return fail(400, 'Upload verification failed');

      default:
        return fail(503, 'Upload service unavailable');
    }
  } catch {
    return fail(503, 'Upload service unavailable');
  }
};
