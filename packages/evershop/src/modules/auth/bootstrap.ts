import { fileURLToPath } from 'node:url';
import { registerJob } from '../../lib/cronjob/jobManager.js';
import { request } from 'express';
import { EvershopRequest } from '../../types/request.js';
import { loginUserWithEmail } from './services/loginUserWithEmail.js';
import { logoutUser } from './services/logoutUser.js';

export default () => {

  registerJob({
    name: 'cleanupAdminTokenRegistry',
    schedule: '30 3 * * *',
    resolve: fileURLToPath(
      new URL('./jobs/cleanupAdminTokenRegistry.js', import.meta.url)
    ),
    enabled: true
  });

  registerJob({
    name: 'cleanupAdminAuthQuota',
    schedule: '0 * * * *',
    resolve: fileURLToPath(
      new URL('./jobs/cleanupAdminAuthQuota.js', import.meta.url)
    ),
    enabled: true
  });

  (request as unknown as EvershopRequest).loginUserWithEmail =
    async function login(email, password, callback) {
      await loginUserWithEmail.bind(this)(email, password);
      if (this.session) {
        await new Promise<void>((resolve, reject) => {
          this.session.save((error: Error | null) => {
            if (error) {
              reject(error);
            } else {
              resolve();
            }
          });
        });
      }
      callback?.(null);
    };

  (request as unknown as EvershopRequest).logoutUser = function logout(
    callback
  ) {
    void logoutUser.bind(this)().then(
      () => callback?.(null),
      (error) => callback?.(error)
    );
  };

  (request as unknown as EvershopRequest).isUserLoggedIn =
    function isUserLoggedIn() {
      return !!this.session?.userID;
    };

  (request as unknown as EvershopRequest).getCurrentUser =
    function getCurrentUser() {
      return this.locals.user;
    };
};
