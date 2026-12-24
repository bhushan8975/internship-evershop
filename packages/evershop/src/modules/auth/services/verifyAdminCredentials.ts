import { select } from '@evershop/postgres-query-builder';
import { pool } from '../../../lib/postgres/connection.js';
import { comparePassword } from '../../../lib/util/passwordHelper.js';
import { buildAdminUserPayload } from './buildAdminUserPayload.js';

export async function verifyAdminCredentials(
  email: string,
  password: string
) {
  const user = await select()
    .from('admin_user')
    .where('email', '=', email)
    .and('status', '=', 1)
    .load(pool);

  const result = comparePassword(
    password,
    user ? user.password : ''
  );

  if (!user || !result) {
    throw new Error('Invalid email or password');
  }

  return buildAdminUserPayload(user);
}
