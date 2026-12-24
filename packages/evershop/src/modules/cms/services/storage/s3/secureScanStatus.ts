import {
  S3Client,
  GetObjectTaggingCommand,
  HeadObjectCommand
} from '@aws-sdk/client-s3';

export interface BoundUpload {
  object_key: string;
  object_version_id: string;
  expected_size: number;
  content_type: string;
  checksum_sha256: string;
}

export type ScanResult =
  | { status: 'PENDING_SCAN' }
  | { status: 'INFECTED' }
  | { status: 'REJECTED' }
  | { status: 'ERROR' }
  | { status: 'VERIFIED'; verifiedKey: string };

export async function inspectBoundUpload(
  upload: BoundUpload
): Promise<ScanResult> {
  const bucket = process.env.AWS_BUCKET_NAME;
  const region = process.env.AWS_REGION;

  if (!bucket || !region) {
    return { status: 'ERROR' };
  }

  if (
    !upload.object_key.startsWith('uploads/evershop/') ||
    !upload.object_version_id ||
    upload.object_version_id === 'null' ||
    upload.object_version_id.length > 1024 ||
    !Number.isSafeInteger(upload.expected_size) ||
    upload.expected_size < 1 ||
    upload.expected_size > 10485760 ||
    !['image/png', 'image/jpeg'].includes(upload.content_type) ||
    !/^[A-Za-z0-9+/]{43}=$/.test(upload.checksum_sha256)
  ) {
    return { status: 'REJECTED' };
  }

  const checksum = Buffer.from(
    upload.checksum_sha256,
    'base64'
  );

  if (
    checksum.length !== 32 ||
    checksum.toString('base64') !== upload.checksum_sha256
  ) {
    return { status: 'REJECTED' };
  }

  const digest = checksum.toString('hex');

  const extension =
    upload.content_type === 'image/png' ? 'png' : 'jpg';

  const verifiedKey =
    `products/verified/${digest}.${extension}`;

  const client = new S3Client({ region });

  try {
    const tags = await client.send(
      new GetObjectTaggingCommand({
        Bucket: bucket,
        Key: upload.object_key,
        VersionId: upload.object_version_id
      })
    );

    if (tags.VersionId !== upload.object_version_id) {
      return { status: 'ERROR' };
    }

    const status = tags.TagSet?.find(
      (tag) => tag.Key === 'MalwareScanStatus'
    )?.Value;

    if (status === 'INFECTED') {
      return { status: 'INFECTED' };
    }

    if (status === 'ERROR') {
      return { status: 'ERROR' };
    }

    if (status !== 'CLEAN') {
      return { status: 'PENDING_SCAN' };
    }

    const verified = await client.send(
      new HeadObjectCommand({
        Bucket: bucket,
        Key: verifiedKey
      })
    );

    if (
      verified.Metadata?.sha256 !== digest ||
      verified.Metadata?.['malware-scan'] !== 'clean' ||
      verified.ContentLength !== upload.expected_size ||
      verified.ContentType !== upload.content_type ||
      verified.ServerSideEncryption !== 'AES256'
    ) {
      return { status: 'REJECTED' };
    }

    return {
      status: 'VERIFIED',
      verifiedKey
    };
  } catch {
    // Fail closed on missing objects or denied access.
    return { status: 'ERROR' };
  } finally {
    client.destroy();
  }
}
