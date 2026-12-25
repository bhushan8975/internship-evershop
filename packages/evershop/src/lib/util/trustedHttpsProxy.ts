import { timingSafeEqual } from 'node:crypto';
import type { IncomingHttpHeaders } from 'node:http';
import { isIP } from 'node:net';

export function applyTrustedHttpsProxy(
  headers: IncomingHttpHeaders,
  method: string,
  expectedToken?: string
): boolean {
  // Preserve existing deployments unless the trusted edge is configured.
  if (!expectedToken) return true;

  const presented = headers['x-internship-https-edge'];
  const clientIp = headers['x-internship-client-ip'];

  delete headers['x-internship-https-edge'];
  delete headers['x-internship-client-ip'];

  const trusted =
    typeof presented === 'string' &&
    Buffer.byteLength(presented) === Buffer.byteLength(expectedToken) &&
    timingSafeEqual(Buffer.from(presented), Buffer.from(expectedToken)) &&
    typeof clientIp === 'string' &&
    isIP(clientIp) !== 0;

  if (trusted) {
    headers['x-forwarded-proto'] = 'https';
    headers['x-forwarded-for'] = clientIp as string;
    return true;
  }

  // Preserve unauthenticated health checks. Reject untrusted mutations.
  headers['x-forwarded-proto'] = 'http';
  delete headers['x-forwarded-for'];

  return method === 'GET' || method === 'HEAD';
}
