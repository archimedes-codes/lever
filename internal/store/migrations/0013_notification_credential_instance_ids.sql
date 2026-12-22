-- 0013_notification_credential_instance_ids.sql — one stable instance id per credential row.
--
-- The composite (user_id, channel) key addresses a credential within one lever
-- installation. An instance id gives each row an identity that remains stable
-- when credentials are exported or moved between installations. Existing rows
-- are backfilled in place; their sealed JSON, enabled flag, version, and
-- timestamps are deliberately untouched.

ALTER TABLE notification_credentials ADD COLUMN instance_id uuid;
UPDATE notification_credentials SET instance_id = gen_random_uuid() WHERE instance_id IS NULL;
ALTER TABLE notification_credentials ADD CONSTRAINT notification_credentials_instance_id_key UNIQUE (instance_id);
ALTER TABLE notification_credentials ALTER COLUMN instance_id SET NOT NULL;
