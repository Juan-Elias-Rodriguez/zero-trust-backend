SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = '{{name}}' AND pid <> pg_backend_pid();
REVOKE app_rw FROM "{{name}}";
DROP ROLE IF EXISTS "{{name}}";
