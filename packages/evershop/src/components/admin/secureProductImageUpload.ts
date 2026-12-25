type UploadOptions = {
  origin?: string;
  request?: typeof fetch;
  pause?: (ms: number) => Promise<void>;
  digest?: (bytes: ArrayBuffer) => Promise<ArrayBuffer>;
};

export async function uploadSecureProductImage(
  file: File,
  createUrl: string,
  options: UploadOptions = {}
): Promise<{ url: string; path: string }> {
  if (
    !['image/png', 'image/jpeg'].includes(file.type) ||
    file.size < 1 ||
    file.size > 10 * 1024 * 1024
  ) {
    throw new Error('Select a PNG or JPEG image up to 10 MB');
  }

  const origin = options.origin ?? window.location.origin;
  const request = options.request ?? fetch;
  const pause = options.pause ??
    ((ms) => new Promise<void>((resolve) => setTimeout(resolve, ms)));

  const endpoint = new URL(createUrl, origin);
  const apiPath = endpoint.pathname.replace(/\/$/, '');

  if (
    endpoint.origin !== origin ||
    endpoint.protocol !== 'https:' ||
    !apiPath.endsWith('/secure-image-uploads') ||
    endpoint.search ||
    endpoint.hash
  ) {
    throw new Error('Invalid secure upload endpoint');
  }

  const bytes = await file.arrayBuffer();
  const digest = new Uint8Array(
    await (options.digest ??
      ((buffer) => crypto.subtle.digest('SHA-256', buffer)))(bytes)
  );

  if (digest.length !== 32) {
    throw new Error('Image checksum verification failed');
  }

  const checksumSHA256 = btoa(String.fromCharCode(...digest));
  const hex = Array.from(digest)
    .map((value) => value.toString(16).padStart(2, '0'))
    .join('');

  const extension = file.type === 'image/png' ? 'png' : 'jpg';

  async function post(path: string, body: object) {
    let response: Response;

    try {
      response = await request(new URL(path, origin).toString(), {
        method: 'POST',
        credentials: 'same-origin',
        redirect: 'error',
        cache: 'no-store',
        headers: {
          'Content-Type': 'application/json',
          'X-Secure-Upload': '1',
          'X-Requested-With': 'XMLHttpRequest'
        },
        body: JSON.stringify(body)
      });
    } catch {
      throw new Error('Secure upload request failed');
    }

    let data: Record<string, unknown> = {};

    try {
      const result = await response.json();
      data = result?.data ?? {};
    } catch {
      // Never expose raw response bodies.
    }

    return { status: response.status, data };
  }

  const created = await post(apiPath, {
    contentType: file.type,
    size: file.size,
    checksumSHA256
  });

  if (created.status !== 201) {
    throw new Error(
      `Upload authorization failed (HTTP ${created.status})`
    );
  }

  const uploadId = created.data.uploadId;
  const uploadUrl = created.data.uploadUrl;

  if (
    typeof uploadId !== 'string' ||
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(uploadId) ||
    typeof uploadUrl !== 'string' ||
    created.data.method !== 'PUT' ||
    created.data.expectedSize !== file.size ||
    created.data.key !== `uploads/evershop/${uploadId}.${extension}`
  ) {
    throw new Error('Invalid upload authorization');
  }

  let signed: URL;

  try {
    signed = new URL(uploadUrl);
  } catch {
    throw new Error('Invalid signed upload destination');
  }

  const bucket = 'internship-evershop-product-images-015896285953';
  const key = `uploads/evershop/${uploadId}.${extension}`;

  const validDestination =
    (
      signed.hostname === `${bucket}.s3.ap-southeast-2.amazonaws.com` &&
      signed.pathname === `/${key}`
    ) ||
    (
      signed.hostname === 's3.ap-southeast-2.amazonaws.com' &&
      signed.pathname === `/${bucket}/${key}`
    );

  if (
    signed.protocol !== 'https:' ||
    !validDestination ||
    signed.username ||
    signed.password ||
    signed.hash ||
    signed.port
  ) {
    throw new Error('Invalid signed upload destination');
  }

  const headers = {
    'If-None-Match': '*',
    'Content-Type': file.type,
    'x-amz-checksum-sha256': checksumSHA256,
    'x-amz-server-side-encryption': 'AES256'
  };

  const required = created.data.requiredHeaders as
    Record<string, string> | undefined;

  if (
    !required ||
    Object.entries(headers).some(
      ([name, value]) => required[name] !== value
    )
  ) {
    throw new Error('Upload integrity requirements do not match');
  }

  let uploaded: Response;

  try {
    uploaded = await request(uploadUrl, {
      method: 'PUT',
      headers,
      body: file,
      credentials: 'omit',
      redirect: 'error',
      referrerPolicy: 'no-referrer'
    });
  } catch {
    throw new Error('S3 image transfer failed');
  }

  if (!uploaded.ok) {
    throw new Error(`S3 upload failed (HTTP ${uploaded.status})`);
  }

  const versionId = uploaded.headers.get('x-amz-version-id');

  if (!versionId || versionId === 'null' || versionId.length > 1024) {
    throw new Error('S3 object version could not be verified');
  }

  const uploadPath = `${apiPath}/${encodeURIComponent(uploadId)}`;

  const completed = await post(`${uploadPath}/complete`, {
    versionId
  });

  if (completed.status !== 202) {
    throw new Error(
      `Image verification failed (HTTP ${completed.status})`
    );
  }

  const verifiedKey = `products/verified/${hex}.${extension}`;
  const expectedUrl =
    `https://d9a8izu6rtttm.cloudfront.net/${verifiedKey}`;

  let wait = 15000;

  for (let attempt = 0; attempt < 12; attempt += 1) {
    await pause(wait);

    const result = await post(`${uploadPath}/status`, {});

    if (result.status === 429) {
      wait = 60000;
      continue;
    }

    wait = 15000;

    if (result.status === 503 || result.status === 202) {
      continue;
    }

    if (result.status !== 200) {
      throw new Error(
        `Scan verification failed (HTTP ${result.status})`
      );
    }

    if (result.data.status === 'VERIFIED') {
      if (result.data.imageUrl !== expectedUrl) {
        throw new Error('Verified image integrity check failed');
      }

      return {
        url: expectedUrl,
        path: verifiedKey
      };
    }

    if (
      ['INFECTED', 'REJECTED', 'EXPIRED'].includes(
        String(result.data.status)
      )
    ) {
      throw new Error('Image rejected by security verification');
    }
  }

  throw new Error('Image scan has not completed. Image was not attached.');
}
