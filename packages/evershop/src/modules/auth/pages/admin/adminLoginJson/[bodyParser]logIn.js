import { enforceAdminAuthQuota } from '../../../services/enforceAdminAuthQuota.js';
import { translate } from '../../../../../lib/locale/translate/translate.js';
import {
  INTERNAL_SERVER_ERROR,
  INVALID_PAYLOAD,
  OK
} from '../../../../../lib/util/httpStatus.js';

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

  const trustedOrigin = process.env.ADMIN_TRUSTED_ORIGIN;
  const requestOrigin = request.headers.origin;

  let validTrustedOrigin = false;

  if (trustedOrigin) {
    try {
      const parsedOrigin = new URL(trustedOrigin);
      validTrustedOrigin =
        parsedOrigin.protocol === 'https:' &&
        parsedOrigin.origin === trustedOrigin &&
        !parsedOrigin.username &&
        !parsedOrigin.password;
    } catch {
      validTrustedOrigin = false;
    }
  }

  if (
    !validTrustedOrigin ||
    typeof requestOrigin !== 'string' ||
    requestOrigin !== trustedOrigin
  ) {
    return response.status(403).json({
      error: {
        status: 403,
        message: 'Forbidden login request'
      }
    });
  }

  const fetchSite = request.headers['sec-fetch-site'];
  const contentType = request.headers['content-type']
    ?.split(';')[0].trim().toLowerCase();

  if (
    request.headers['x-admin-csrf'] !== '1' ||
    contentType !== 'application/json' ||
    (fetchSite !== undefined && fetchSite !== 'same-origin')
  ) {
    return response.status(403).json({
      error: {
        status: 403,
        message: 'Forbidden login request'
      }
    });
  }

  if (!(await enforceAdminAuthQuota(request, response, 'credential'))) {
    return;
  }

  try {
    const message = translate('Invalid email or password');
    const { body } = request;
    const { email, password } = body;
    await request.loginUserWithEmail(email, password, (error) => {
      if (error) {
        response.status(INTERNAL_SERVER_ERROR);
        response.json({
          error: {
            status: INTERNAL_SERVER_ERROR,
            message
          }
        });
      } else {
        response.status(OK);
        response.$body = {
          data: {}
        };
        next();
      }
    });
  } catch (error) {
    response.status(INVALID_PAYLOAD).json({
      error: {
        message: error.message,
        status: INVALID_PAYLOAD
      }
    });
  }
};
