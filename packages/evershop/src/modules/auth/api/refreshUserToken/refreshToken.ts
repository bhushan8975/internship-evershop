import { rotateAdminRefreshToken } from '../../services/rotateAdminRefreshToken.js';
import { enforceAdminAuthQuota } from '../../services/enforceAdminAuthQuota.js';
import { isTrustedTokenRequest } from '../../services/isTrustedTokenRequest.js';
import {
  INVALID_PAYLOAD,
  UNAUTHORIZED
} from '../../../../lib/util/httpStatus.js';

export default async (request, response, next) => {
  response.set('Cache-Control', 'no-store');

  if (request.method !== 'POST') {
    response.set('Allow', 'POST');
    return response.status(405).json({
      error: {
        status: 405,
        message: 'Method not allowed'
      }
    });
  }

  if (!isTrustedTokenRequest(request.headers)) {
    return response.status(403).json({
      error: {
        status: 403,
        message: 'Forbidden token request'
      }
    });
  }

  const contentType = request.headers['content-type']
    ?.split(';')[0].trim().toLowerCase();

  if (contentType !== 'application/json') {
    return response.status(415).json({
      error: {
        status: 415,
        message: 'Unsupported media type'
      }
    });
  }

  const { refreshToken } = request.body ?? {};

  if (
    typeof refreshToken !== 'string' ||
    refreshToken.length === 0 ||
    refreshToken.length > 16384
  ) {
    return response.status(INVALID_PAYLOAD).json({
      error: {
        status: INVALID_PAYLOAD,
        message: 'Refresh token is required'
      }
    });
  }

  if (!(await enforceAdminAuthQuota(request, response, 'refresh'))) {
    return;
  }

  try {
    const tokens = await rotateAdminRefreshToken(refreshToken);

    if (
      !tokens ||
      typeof tokens.accessToken !== 'string' ||
      typeof tokens.refreshToken !== 'string'
    ) {
      return response.status(UNAUTHORIZED).json({
        error: {
          status: UNAUTHORIZED,
          message: 'Invalid refresh token'
        }
      });
    }

    return response.json({
      data: {
        accessToken: tokens.accessToken,
        refreshToken: tokens.refreshToken
      }
    });
  } catch {
    return response.status(UNAUTHORIZED).json({
      error: {
        status: UNAUTHORIZED,
        message: 'Invalid refresh token'
      }
    });
  }
};
