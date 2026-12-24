import {
  isLegacyStoragePathAllowed
} from '../../services/storage/protectedStoragePath.js';

import { OK } from '../../../../lib/util/httpStatus.js';
import { deleteFile } from '../../services/deleteFile.js';

export default async (request, response, next) => {
  const path = request.params[0] || '';

  if (!isLegacyStoragePathAllowed(path)) {
    return response.status(403).json({
      error: {
        status: 403,
        message: 'Storage operation is not permitted'
      }
    });
  }

  await deleteFile(path);
  response.status(OK).json({
    data: {
      path
    }
  });
};
