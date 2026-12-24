import type { IncomingHttpHeaders } from 'node:http';

export function isTrustedTokenRequest(
  headers: IncomingHttpHeaders
): boolean {
  const origin = headers.origin;
  const fetchSite = headers['sec-fetch-site'];

  const hasFetchMetadata = Object.keys(headers).some(
    name => name.toLowerCase().startsWith('sec-fetch-')
  );

  // Non-browser clients may authenticate without Origin.
  if (origin === undefined) {
    return !hasFetchMetadata;
  }

  if (
    typeof origin !== 'string' ||
    (fetchSite !== undefined && fetchSite !== 'same-origin')
  ) {
    return false;
  }

  const trustedOrigin = process.env.ADMIN_TRUSTED_ORIGIN;

  if (!trustedOrigin) {
    return false;
  }

  try {
    const parsed = new URL(trustedOrigin);

    return (
      parsed.protocol === 'https:' &&
      parsed.origin === trustedOrigin &&
      !parsed.username &&
      !parsed.password &&
      origin === trustedOrigin
    );
  } catch {
    return false;
  }
}
