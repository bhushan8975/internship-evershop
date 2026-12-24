import type { EvershopRequest } from '../../../../types/request.js';

import {
  authorizeSecureUpload
} from '../../services/storage/s3/secureUploadRequestGuard.js';

import {
  consumeUploadQuota
} from '../../services/storage/s3/uploadRateLimit.js';

import {
  createOwnedUpload
} from '../../services/storage/s3/createOwnedUpload.js';

export default async (
  request: EvershopRequest,
  response
) => {
  response.setHeader('Cache-Control', 'no-store');

  // Disabled by default until deployment approval.
  if (process.env.SECURE_UPLOAD_ENABLED !== 'true') {
    return response.status(503).json({
      error: {
        status: 503,
        message: 'Secure upload is not enabled'
      }
    });
  }

  try {
    const owner = await authorizeSecureUpload(request);

    if (!owner) {
      return response.status(403).json({
        error: {
          status: 403,
          message: 'Forbidden'
        }
      });
    }

    const allowed = await consumeUploadQuota(owner);

    if (!allowed) {
      response.setHeader('Retry-After', '60');

      return response.status(429).json({
        error: {
          status: 429,
          message: 'Upload rate limit exceeded'
        }
      });
    }

    const body = request.body;

    if (
      !body ||
      typeof body !== 'object' ||
      Array.isArray(body) ||
      typeof body.contentType !== 'string' ||
      !['image/png', 'image/jpeg'].includes(body.contentType) ||
      !Number.isSafeInteger(body.size) ||
      body.size < 1 ||
      body.size > 10485760 ||
      typeof body.checksumSHA256 !== 'string' ||
      !/^[A-Za-z0-9+/]{43}=$/.test(body.checksumSHA256) ||
      Buffer.from(body.checksumSHA256, 'base64')
        .toString('base64') !== body.checksumSHA256
    ) {
      return response.status(400).json({
        error: {
          status: 400,
          message: 'Invalid upload request'
        }
      });
    }

    const upload = await createOwnedUpload(owner, {
      contentType: body.contentType,
      size: body.size,
      checksumSHA256: body.checksumSHA256
    });

    return response.status(201).json({
      data: upload
    });
  } catch {
    // Never expose credentials, signed URLs or DB errors.
    return response.status(503).json({
      error: {
        status: 503,
        message: 'Upload service unavailable'
      }
    });
  }
};
