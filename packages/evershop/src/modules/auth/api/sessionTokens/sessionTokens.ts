import {
  INTERNAL_SERVER_ERROR,
  OK,
  UNAUTHORIZED
} from '../../../../lib/util/httpStatus.js';
import { issueAdminTokens } from '../../services/issueAdminTokens.js';
import { CurrentUser, EvershopRequest } from '../../../../types/request.js';
import { EvershopResponse } from '../../../../types/response.js';

/**
 * Mint an admin-scoped JWT pair from an established admin session cookie.
 *
 * Use case: a same-origin browser script that already has an authenticated
 * admin session needs a JWT pair to call the EverShop REST/GraphQL APIs
 * (or hand off to a third-party service that will impersonate the admin
 * via the access token + refresh flow at `/api/user/token/refresh`).
 *
 * Generic and not tied to any particular consumer — the route's access is
 * `private`, which means the global admin-auth middleware enforces a valid
 * admin session before this handler runs. If the request reaches here,
 * `request.locals.user` is the authenticated admin.
 */
export default async (
  request: EvershopRequest,
  response: EvershopResponse
) => {
  response.set('Cache-Control', 'no-store');

  if (request.method !== 'POST') {
    response.set('Allow', 'POST');
    return response.status(405).json({
      error: { status: 405, message: 'Method not allowed' }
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
        message: 'Forbidden token request'
      }
    });
  }

  const fetchSite = request.headers['sec-fetch-site'];
  const contentType = request.headers['content-type']
    ?.split(';')[0].trim().toLowerCase();

  if (
    request.headers.authorization !== undefined ||
    request.headers['x-admin-csrf'] !== '1' ||
    contentType !== 'application/json' ||
    (fetchSite !== undefined && fetchSite !== 'same-origin')
  ) {
    return response.status(403).json({
      error: { status: 403, message: 'Forbidden token request' }
    });
  }

  const verifiedSession = (
    request as EvershopRequest & {
      verifiedAdminSession?: number;
      verifiedAdminSessionId?: string;
    }
  ).verifiedAdminSession;

  const verifiedSessionId = (
    request as EvershopRequest & {
      verifiedAdminSessionId?: string;
    }
  ).verifiedAdminSessionId;

  const user = request.locals.user as CurrentUser | null | undefined;
  if (
    !user ||
    !verifiedSession ||
    typeof verifiedSessionId !== 'string' ||
    verifiedSessionId.length === 0 ||
    verifiedSession !== user.admin_user_id
  ) {
    response.status(UNAUTHORIZED).json({
      error: {
        status: UNAUTHORIZED,
        message: 'No authenticated admin session'
      }
    });
    return;
  }

  try {
    const safeUser: CurrentUser = {
      admin_user_id: user.admin_user_id,
      uuid: user.uuid,
      email: user.email,
      full_name: user.full_name,
      status: user.status,
      roles: user.roles,
      created_at: user.created_at,
      updated_at: user.updated_at
    };

    const { accessToken, refreshToken } =
      await issueAdminTokens(safeUser, verifiedSessionId);
    response.status(OK).json({
      data: {
        accessToken,
        refreshToken
      }
    });
  } catch (error) {
    response.status(INTERNAL_SERVER_ERROR).json({
      error: {
        status: INTERNAL_SERVER_ERROR,
        message: 'Failed to mint tokens'
      }
    });
  }
};
