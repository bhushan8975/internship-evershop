import { getAdminSessionCookieName } from '../../../services/getAdminSessionCookieName.js';
import isProductionMode from '../../../../../lib/util/isProductionMode.js';

import {
  INTERNAL_SERVER_ERROR,
  OK
} from '../../../../../lib/util/httpStatus.js';

export default (request, response, next) => {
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
        message: 'Forbidden logout request'
      }
    });
  }

  const fetchSite = request.headers['sec-fetch-site'];
  const contentType = request.headers['content-type']
    ?.split(';')[0].trim().toLowerCase();

  // A custom header prevents ordinary cross-origin form submissions.
  // Reject cross-origin and same-site cross-origin browser requests.
  if (
    request.headers['x-admin-csrf'] !== '1' ||
    contentType !== 'application/json' ||
    (fetchSite !== undefined && fetchSite !== 'same-origin')
  ) {
    return response.status(403).json({
      error: {
        status: 403,
        message: 'Forbidden logout request'
      }
    });
  }

  try {
    request.logoutUser((error) => {
      if (error) {
        response.status(INTERNAL_SERVER_ERROR);
        response.json({
          error: {
            status: INTERNAL_SERVER_ERROR,
            message: error.message
          }
        });
      } else {
        try {
          response.clearCookie(getAdminSessionCookieName(), {
            path: '/',
            httpOnly: true,
            sameSite: 'lax',
            secure: isProductionMode()
          });
          response.status(OK);
          response.$body = {
            data: {}
          };
          next();
        } catch (callbackError) {
          next(callbackError);
        }
      }
    });
  } catch (error) {
    response.status(INTERNAL_SERVER_ERROR);
    response.json({
      error: {
        status: INTERNAL_SERVER_ERROR,
        message: error.message
      }
    });
  }
};
