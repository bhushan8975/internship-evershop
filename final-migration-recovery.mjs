import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import {
  startTransaction,
  commit,
  rollback
} from '@evershop/postgres-query-builder';

import { pool } from './packages/evershop/dist/lib/postgres/connection.js';

import { hashPassword } from './packages/evershop/dist/lib/util/passwordHelper.js';

import { migrate } from './packages/evershop/dist/bin/lib/bootstrap/migrate.js';

import { getCoreModules } from './packages/evershop/dist/bin/lib/loadModules.js';

assert.equal(
  process.env.DB_NAME,
  'internship_final_runtime_test'
);

assert.match(
  process.env.DB_HOST,
  /^\/tmp\/internship-final-db\.[^/]+\/socket$/
);

const connection = await pool.connect();

let transaction = false;

try {
  const identity = await connection.query(
    'SELECT current_database() AS db, inet_server_addr() AS addr'
  );

  assert.equal(
    identity.rows[0].db,
    'internship_final_runtime_test'
  );

  assert.equal(identity.rows[0].addr, null);

  await startTransaction(connection);
  transaction = true;

  await connection.query(`
    CREATE TABLE admin_user (
      admin_user_id INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
      uuid UUID NOT NULL DEFAULT gen_random_uuid(),
      status boolean NOT NULL DEFAULT TRUE,
      email varchar NOT NULL,
      password varchar NOT NULL,
      full_name varchar DEFAULT NULL,
      created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
      updated_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
      CONSTRAINT "ADMIN_USER_EMAIL_UNIQUE" UNIQUE(email),
      CONSTRAINT "ADMIN_USER_UUID_UNIQUE" UNIQUE(uuid)
    )
  `);

  const password = randomBytes(32).toString('hex');

  await connection.query(
    `INSERT INTO admin_user
      (email, password, full_name)
     VALUES ($1, $2, $3)`,
    [
      'internship-test@example.invalid',
      await hashPassword(password),
      'Internship Test Admin'
    ]
  );

  console.log('Synthetic Admin: PASS');

  const modules = getCoreModules();

  console.log('Core Modules:', modules.length);

  await migrate(modules, connection);

  const required = [
    'admin_user',
    'admin_token_family',
    'admin_refresh_token',
    'admin_revoked_session',
    'secure_image_upload',
    'secure_upload_rate_limit'
  ];

  for (const table of required) {
    const result = await connection.query(
      'SELECT to_regclass($1) AS name',
      [`public.${table}`]
    );

    assert.ok(result.rows[0].name);
    console.log('PASS:', table);
  }

  await commit(connection);
  transaction = false;

  console.log('Actual Migration Runner: PASS');
  console.log('Migration Transaction: COMMITTED');

} catch (error) {
  if (transaction) {
    await rollback(connection);
  } else {
    connection.release(true);
  }

  throw error;
} finally {
  await pool.end();
}
