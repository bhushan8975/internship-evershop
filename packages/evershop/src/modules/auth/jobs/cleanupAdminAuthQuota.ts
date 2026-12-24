import { cleanupAdminAuthQuota } from '../services/cleanupAdminAuthQuota.js';

export default async function cleanupAdminAuthQuotaJob(): Promise<void> {
  await cleanupAdminAuthQuota();
}
