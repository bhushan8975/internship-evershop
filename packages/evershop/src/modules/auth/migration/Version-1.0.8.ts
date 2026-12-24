import type { PoolClient } from 'pg';

export default async (connection: PoolClient) => {
  await connection.query(`
    CREATE OR REPLACE FUNCTION
      revoke_admin_token_families_on_account_change()
    RETURNS trigger
    LANGUAGE plpgsql
    AS $function$
    DECLARE
      reason VARCHAR(32);
    BEGIN
      IF TG_OP = 'DELETE' THEN
        reason := 'account_disabled';

      ELSIF NEW.uuid IS DISTINCT FROM OLD.uuid
         OR NEW.admin_user_id IS DISTINCT FROM OLD.admin_user_id THEN
        reason := 'manual';

      ELSIF NEW.status IS DISTINCT FROM OLD.status
         AND NEW.status IS DISTINCT FROM TRUE THEN
        reason := 'account_disabled';

      ELSIF NEW.password IS DISTINCT FROM OLD.password THEN
        reason := 'password_changed';

      ELSIF (to_jsonb(NEW)->'roles') IS DISTINCT FROM (to_jsonb(OLD)->'roles') THEN
        reason := 'manual';

      ELSE
        RETURN NEW;
      END IF;

      UPDATE admin_token_family
      SET revoked_at = GREATEST(
            clock_timestamp(),
            created_at
          ),
          revoke_reason = reason
      WHERE admin_user_id = OLD.admin_user_id
        AND admin_uuid = OLD.uuid
        AND revoked_at IS NULL;

      IF TG_OP = 'DELETE' THEN
        RETURN OLD;
      END IF;

      RETURN NEW;
    END;
    $function$
  `);

  await connection.query(`
    DROP TRIGGER IF EXISTS
      admin_account_token_revocation_trigger
    ON admin_user
  `);

  await connection.query(`
    CREATE TRIGGER
      admin_account_token_revocation_trigger
    AFTER UPDATE OR DELETE
    ON admin_user
    FOR EACH ROW
    EXECUTE FUNCTION
      revoke_admin_token_families_on_account_change()
  `);
};
