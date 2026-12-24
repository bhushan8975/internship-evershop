import { randomUUID } from 'node:crypto';
import {
  S3Client,
  PutObjectCommand
} from '@aws-sdk/client-s3';
import { getSignedUrl } from '@aws-sdk/s3-request-presigner';

const MAX_IMAGE_SIZE = 10 * 1024 * 1024;
const URL_EXPIRY = 300;

const allowedTypes: Record<string, string> = {
  'image/png': 'png',
  'image/jpeg': 'jpg'
};

export interface SecureUploadRequest {
  contentType: string;
  size: number;
  checksumSHA256: string;
}

export async function createSecureImageUpload(
  input: SecureUploadRequest
) {
  const { contentType, size, checksumSHA256 } = input;

  if (!Object.prototype.hasOwnProperty.call(
    allowedTypes, contentType
  )) {
    throw new Error('Unsupported image type');
  }

  if (
    !Number.isSafeInteger(size) ||
    size <= 0 ||
    size > MAX_IMAGE_SIZE
  ) {
    throw new Error('Invalid image size');
  }

  if (
    typeof checksumSHA256 !== 'string' ||
    !/^[A-Za-z0-9+/]{43}=$/.test(checksumSHA256)
  ) {
    throw new Error('Invalid SHA256 checksum');
  }

  const checksum = Buffer.from(checksumSHA256, 'base64');

  if (
    checksum.length !== 32 ||
    checksum.toString('base64') !== checksumSHA256
  ) {
    throw new Error('Invalid SHA256 checksum encoding');
  }

  const bucket = process.env.AWS_BUCKET_NAME;
  const region = process.env.AWS_REGION;

  if (!bucket || !region) {
    throw new Error('S3 configuration unavailable');
  }

  const uploadId = randomUUID();

  const key =
    `uploads/evershop/${uploadId}.` +
    allowedTypes[contentType];

  const client = new S3Client({ region });

  const command = new PutObjectCommand({
    Bucket: bucket,
    Key: key,
    ContentType: contentType,
    ContentLength: size,
    ChecksumSHA256: checksumSHA256,
    ServerSideEncryption: 'AES256',
        IfNoneMatch: '*'
  });

  try {
    const uploadUrl = await getSignedUrl(
      client,
      command,
      {
        expiresIn: URL_EXPIRY,
        signableHeaders: new Set(['if-none-match', 
          'content-type',
          'content-length'
        ]),
        unhoistableHeaders: new Set([
          'x-amz-checksum-sha256',
          'x-amz-server-side-encryption'
        ])
      }
    );

    return {
      uploadId,
      key,
      uploadUrl,
      method: 'PUT',
      expiresIn: URL_EXPIRY,
      expectedSize: size,
      requiredHeaders: {
        'If-None-Match': '*',
        'Content-Type': contentType,
        'x-amz-checksum-sha256': checksumSHA256,
        'x-amz-server-side-encryption': 'AES256'
      },
      status: 'PENDING_SCAN'
    };
  } finally {
    client.destroy();
  }
}
