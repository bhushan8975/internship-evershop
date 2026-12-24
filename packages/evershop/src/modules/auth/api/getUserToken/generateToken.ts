import { enforceAdminAuthQuota } from '../../services/enforceAdminAuthQuota.js';
import { isTrustedTokenRequest } from '../../services/isTrustedTokenRequest.js';
import { issueAdminTokens } from '../../services/issueAdminTokens.js';
import { CurrentUser, EvershopRequest } from '../../../../types/request.js';
import { EvershopResponse } from '../../../../types/response.js';
import { verifyAdminCredentials } from '../../services/verifyAdminCredentials.js';

export default async (
  request: EvershopRequest,
  response: EvershopResponse,
  next
) => {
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

  const body = request.body;

  if (
    !body ||
    typeof body !== 'object' ||
    Array.isArray(body) ||
    Object.keys(body).some(
      key => key !== 'email' && key !== 'password'
    ) ||
    typeof body.email !== 'string' ||
    body.email.length === 0 ||
    body.email.length > 254 ||
    typeof body.password !== 'string' ||
    body.password.length === 0 ||
    body.password.length > 1024
  ) {
    return response.status(400).json({
      error: {
        status: 400,
        message: 'Invalid credentials payload'
      }
    });
  }

  const { email, password } = body;

  let authenticatedUser: CurrentUser;

  if (!(await enforceAdminAuthQuota(request, response, 'credential'))) {
    return;
  }

  try {
    authenticatedUser = await verifyAdminCredentials(
      email,
      password
    );
  } catch {
    return response.status(401).json({
      error: {
        status: 401,
        message: 'Invalid email or password'
      }
    });
  }

  try {
    const user = authenticatedUser;

    if (
      !user ||
      !Number.isSafeInteger(user.admin_user_id) ||
      user.admin_user_id <= 0 ||
      typeof user.uuid !== 'string' ||
      user.uuid.length === 0 ||
      user.status !== 1
    ) {
      return response.status(401).json({
        error: {
          status: 401,
          message: 'Invalid email or password'
        }
      });
    }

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
      await issueAdminTokens(safeUser);

    return response.status(200).json({
      data: {
        accessToken,
        refreshToken
      }
    });
  } catch {
    return response.status(500).json({
      error: {
        status: 500,
        message: 'Unable to generate tokens'
      }
    });
  }
};
