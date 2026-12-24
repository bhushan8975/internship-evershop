import { cleanupAdminTokenRegistry } from '../services/cleanupAdminTokenRegistry.js';

export default async function cleanupAdminTokenRegistryJob(): Promise<void> {
  await cleanupAdminTokenRegistry();
}
