import { validateAdminAccessToken } from '../../services/validateAdminAccessToken.js';
import { UNAUTHORIZED } from '../../../../lib/util/httpStatus.js';
import { decodeToken, TOKEN_TYPES } from '../../../../lib/util/jwt.js';
import { EvershopRequest } from '../../../../types/request.js';

export default async (request: EvershopRequest, response, next) => {
  try {
    // Get token from Authorization header
    const authHeader = request.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return next();
    }
    const token = authHeader.substring(7);
    const decodedWithoutVerification = decodeToken(token);

    if (
      !decodedWithoutVerification ||
      decodedWithoutVerification.tokenType !== TOKEN_TYPES.ADMIN
    ) {
      // If token type is not admin, skip processing
      return next();
    }
    // Verify token
    const activeAdmin = await validateAdminAccessToken(token);

    if (!activeAdmin) {
      throw new Error('Invalid admin access token');
    }

    request.locals = request.locals || {};
    request.locals.user = activeAdmin;

    return next();
  } catch (error) {
    response.status(UNAUTHORIZED);
    return response.json({
      error: {
        status: UNAUTHORIZED,
        message: 'Invalid token'
      }
    });
  }
};
