#!/bin/sh
# Lo ejecuta la imagen oficial de Postgres al inicializar el volumen. Las contraseñas llegan por entorno.
set -eu
psql -v ON_ERROR_STOP=1 -v vault_pw="$VAULT_DB_PASSWORD" \
  --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" -f /infra-sql/init.sql
