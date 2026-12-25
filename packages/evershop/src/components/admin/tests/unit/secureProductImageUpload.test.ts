import { describe, expect, it, jest } from '@jest/globals';
import { uploadSecureProductImage } from '../../secureProductImageUpload.js';

const origin =
  'https://tyvraaw3b6.execute-api.ap-southeast-2.amazonaws.com';

const endpoint = `${origin}/api/secure-image-uploads`;

const id = '12345678-1234-4234-8234-123456789abc';
const key = `uploads/evershop/${id}.png`;
const signedUrl =
  `https://internship-evershop-product-images-015896285953.s3.ap-southeast-2.amazonaws.com/${key}?X-Amz-Signature=test`;

const checksum = 'A'.repeat(43) + '=';
const verifiedKey = `products/verified/${'0'.repeat(64)}.png`;
const verifiedUrl = `https://d9a8izu6rtttm.cloudfront.net/${verifiedKey}`;

const file = {
  type: 'image/png',
  size: 3,
  arrayBuffer: async () => new Uint8Array([1, 2, 3]).buffer
} as File;

const authorization = {
  uploadId: id,
  key,
  uploadUrl: signedUrl,
  method: 'PUT',
  expectedSize: 3,
  requiredHeaders: {
    'If-None-Match': '*',
    'Content-Type': 'image/png',
    'x-amz-checksum-sha256': checksum,
    'x-amz-server-side-encryption': 'AES256'
  }
};

function response(
  status: number,
  data: object = {},
  version: string | null = null
): Response {
  return {
    status,
    ok: status >= 200 && status < 300,
    json: async () => ({ data }),
    headers: {
      get: (name: string) =>
        name.toLowerCase() === 'x-amz-version-id' ? version : null
    }
  } as unknown as Response;
}

function options(request: typeof fetch) {
  return {
    origin,
    request,
    pause: async () => {},
    digest: async () => new Uint8Array(32).buffer
  };
}

describe('secure product image upload', () => {
  it('returns only an exactly verified image', async () => {
    const request = jest.fn<typeof fetch>()
      .mockResolvedValueOnce(response(201, authorization))
      .mockResolvedValueOnce(response(200, {}, 'version-1'))
      .mockResolvedValueOnce(response(202))
      .mockResolvedValueOnce(response(200, {
        status: 'VERIFIED',
        imageUrl: verifiedUrl
      }));

    await expect(
      uploadSecureProductImage(file, endpoint, options(request))
    ).resolves.toEqual({
      url: verifiedUrl,
      path: verifiedKey
    });

    expect(request).toHaveBeenCalledTimes(4);
    expect(request).toHaveBeenNthCalledWith(
      2,
      signedUrl,
      expect.objectContaining({
        method: 'PUT',
        credentials: 'omit'
      })
    );
  });

  it('rejects infected images', async () => {
    const request = jest.fn<typeof fetch>()
      .mockResolvedValueOnce(response(201, authorization))
      .mockResolvedValueOnce(response(200, {}, 'version-1'))
      .mockResolvedValueOnce(response(202))
      .mockResolvedValueOnce(response(200, {
        status: 'INFECTED'
      }));

    await expect(
      uploadSecureProductImage(file, endpoint, options(request))
    ).rejects.toThrow('Image rejected');
  });

  it('rejects missing S3 version IDs', async () => {
    const request = jest.fn<typeof fetch>()
      .mockResolvedValueOnce(response(201, authorization))
      .mockResolvedValueOnce(response(200));

    await expect(
      uploadSecureProductImage(file, endpoint, options(request))
    ).rejects.toThrow('object version');

    expect(request).toHaveBeenCalledTimes(2);
  });

  it('rejects an unauthorized upload destination', async () => {
    const request = jest.fn<typeof fetch>()
      .mockResolvedValueOnce(response(201, {
        ...authorization,
        uploadUrl: 'https://example.com/upload'
      }));

    await expect(
      uploadSecureProductImage(file, endpoint, options(request))
    ).rejects.toThrow('Invalid signed upload destination');

    expect(request).toHaveBeenCalledTimes(1);
  });
});
