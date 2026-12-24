import { pool } from '../../../lib/postgres/connection.js';
import { revokeAdminSession } from './revokeAdminSession.js';
import { hookable, hookBefore, hookAfter } from '../../../lib/util/hookable.js';

/**
 * Logout a current user. This function must be accessed from the request object (request.logoutUser(callback))
 */
// Named function expression so .name === 'logoutUser' for the hookable key
const _logoutUser = async function logoutUser(
  this: any
): Promise<void> {
  if (this.session && this.session.userID != null) {
    const adminId = this.session.userID;
    const sessionId = this.sessionID;

    if (
      typeof adminId !== 'number' ||
      !Number.isSafeInteger(adminId) ||
      adminId <= 0 ||
      typeof sessionId !== 'string' ||
      sessionId.length === 0 ||
      sessionId.length > 512
    ) {
      throw new Error('Invalid admin session identity');
    }

    const admin = await pool.query(
      `SELECT uuid
       FROM admin_user
       WHERE admin_user_id = $1`,
      [adminId]
    );

    if (admin.rowCount !== 1) {
      throw new Error('Invalid admin identity');
    }

    await revokeAdminSession(
      adminId,
      admin.rows[0].uuid,
      sessionId
    );
  }

  this.locals.user = undefined;
  if (this.session) {
    this.session.userID = undefined;
    await new Promise<void>((resolve, reject) => {
      this.session.destroy((error: Error | null) => {
        if (error) {
          reject(error);
        } else {
          resolve();
        }
      });
    });
  }
};

export async function logoutUser(this: any): Promise<void> {
  await hookable(_logoutUser.bind(this))();
}

export function hookBeforeLogoutUser(
  callback: (this: any) => void | Promise<void>,
  priority: number = 10
): void {
  hookBefore('logoutUser', callback, priority);
}

export function hookAfterLogoutUser(
  callback: (this: any) => void | Promise<void>,
  priority: number = 10
): void {
  hookAfter('logoutUser', callback, priority);
}
