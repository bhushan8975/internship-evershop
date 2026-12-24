import {
  isLegacyStoragePathAllowed
} from '../../services/storage/protectedStoragePath.js';

import { basename } from 'path';
import { OK } from '../../../../lib/util/httpStatus.js';
import { createFolder } from '../../services/createFolder.js';

export default async (request, response, next) => {
  const { path } = request.body || '';

  if (!isLegacyStoragePathAllowed(path)) {
    return response.status(403).json({
      error: {
        status: 403,
        message: 'Storage operation is not permitted'
      }
    });
  }

  await createFolder(path);
  response.status(OK).json({
    data: {
      path,
      name: basename(path)
    }
  });
};
