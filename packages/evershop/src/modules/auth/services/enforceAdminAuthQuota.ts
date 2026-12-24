import { isIP } from 'node:net';
import type { Request, Response } from 'express';
import {
  consumeAdminAuthQuota,
  ADMIN_AUTH_WINDOW_SECONDS
} from './consumeAdminAuthQuota.js';
import type {
  AdminAuthScope
} from './consumeAdminAuthQuota.js';

export async function enforceAdminAuthQuota(
  request: Request,
  response: Response,
  scope: AdminAuthScope
): Promise<boolean> {
  response.set('Cache-Control', 'no-store');

  try {
    const ip = request.ip;

    if (typeof ip !== 'string' || !isIP(ip)) {
      throw new Error('Invalid client address');
    }

    let subject = ip;

    if (isIP(ip) === 6) {
      const canonical = new URL(
        `http://[${ip}]/`
      ).hostname.slice(1, -1);

      const mapped = canonical.match(
        /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/
      );

      if (mapped) {
        const high = parseInt(mapped[1], 16);
        const low = parseInt(mapped[2], 16);

        subject = [
          high >> 8,
          high & 255,
          low >> 8,
          low & 255
        ].join('.');
      } else {
        subject = canonical;
      }
    }

    const allowed = await consumeAdminAuthQuota(
      scope,
      subject
    );

    if (!allowed) {
      response.set(
        'Retry-After',
        String(ADMIN_AUTH_WINDOW_SECONDS)
      );

      response.status(429).json({
        error: {
          status: 429,
          message: 'Too many authentication requests'
        }
      });

      return false;
    }

    return true;
  } catch {
    response.status(503).json({
      error: {
        status: 503,
        message: 'Authentication temporarily unavailable'
      }
    });

    return false;
  }
}
