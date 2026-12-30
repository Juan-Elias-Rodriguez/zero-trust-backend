-- Se ejecuta UNA vez al crear la base (lo dispara init.sh). Variables de psql: :vault_pw (contraseña de vault_admin).
-- Esquema mínimo de la app + roles. Ninguna contraseña está escrita acá.
CREATE TABLE IF NOT EXISTS public.records (
  id         serial PRIMARY KEY,
  title      text NOT NULL,
  owner      text NOT NULL,
  dept       text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

-- Rol "grupo" sin login: define el MÍNIMO que puede hacer cualquier usuario efímero del backend.
CREATE ROLE app_rw NOLOGIN;
GRANT CONNECT ON DATABASE :"DBNAME" TO app_rw;
GRANT USAGE ON SCHEMA public TO app_rw;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO app_rw;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO app_rw;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO app_rw;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO app_rw;

-- Usuario con el que Vault administra a los efímeros. NO es superusuario: solo puede crear/borrar roles
-- y repartir app_rw. Después de configurar Vault, setup-vault.sh rota su contraseña (solo Vault la conoce).
CREATE ROLE vault_admin WITH LOGIN CREATEROLE PASSWORD :'vault_pw';
GRANT app_rw TO vault_admin WITH ADMIN OPTION;
GRANT pg_signal_backend TO vault_admin;   -- permite cortar las sesiones de un usuario revocado
