#!/usr/bin/env bash
# Aprovisiona Vault: Database Secrets Engine + rol dinámico backend-service-role (TTL 5 min, Max TTL 30 min)
# + política de mínimo privilegio + token para el backend. Se corre DESPUÉS de "docker compose up -d".
# Uso (desde la raíz del repo, en Git Bash):  bash infra/setup-vault.sh
set -euo pipefail
cd "$(dirname "$0")"

[ -f .env ] || { echo "Falta infra/.env (copiá infra/.env.example y completalo)"; exit 1; }
set -a; . ./.env; set +a
: "${VAULT_DEV_ROOT_TOKEN:?}" "${VAULT_DB_PASSWORD:?}"

# Todos los comandos 'vault' corren DENTRO del contenedor de Vault (no hace falta instalar nada).
V() { docker compose exec -T -e VAULT_ADDR=http://127.0.0.1:8200 -e VAULT_TOKEN="$VAULT_DEV_ROOT_TOKEN" vault vault "$@"; }

echo "[1/6] Esperando a Vault..."
for i in $(seq 1 30); do V status >/dev/null 2>&1 && break; sleep 1; done
V status >/dev/null || { echo "Vault no responde"; exit 1; }

echo "[2/6] Habilitando el Database Secrets Engine..."
MOUNTS="$(V secrets list -format=json)"
if grep -q '"database/"' <<<"$MOUNTS"; then echo "      (ya estaba habilitado)"; else V secrets enable database; fi

echo "[3/6] Configurando la conexión de Vault hacia PostgreSQL (usuario vault_admin)..."
if V read database/config/appdb >/dev/null 2>&1; then
  echo "      (ya estaba configurada; no se vuelve a escribir la contraseña)"
else
  V write database/config/appdb \
    plugin_name=postgresql-database-plugin \
    allowed_roles=backend-service-role \
    connection_url='postgresql://{{username}}:{{password}}@postgres:5432/appdb?sslmode=disable' \
    username=vault_admin password="$VAULT_DB_PASSWORD"
  # A partir de acá la contraseña de vault_admin la conoce SOLO Vault (ni siquiera infra/.env sirve ya).
  V write -force database/rotate-root/appdb
  echo "      contraseña de vault_admin rotada: solo Vault la conoce"
fi

echo "[4/6] Creando el rol dinámico backend-service-role (TTL 5m, Max TTL 30m, mínimo privilegio)..."
V write database/roles/backend-service-role \
  db_name=appdb \
  creation_statements=@/vault-config/creation.sql \
  revocation_statements=@/vault-config/revocation.sql \
  default_ttl=5m max_ttl=30m

echo "[5/6] Creando la política del backend (solo leer ESE rol y revocar leases)..."
V policy write backend-service /vault-config/backend-policy.hcl

echo "[6/6] Emitiendo un token para el backend (política backend-service, no root)..."
umask 077
TOKEN="$(V token create -policy=backend-service -period=24h -orphan -field=token)"
printf 'VAULT_TOKEN=%s\n' "$TOKEN" > .env.runtime     # archivo ignorado por Git; el token NO se imprime
unset TOKEN

echo
echo "Rol configurado:"
V read database/roles/backend-service-role | grep -E "default_ttl|max_ttl|db_name"
echo
echo "Listo. Token del backend guardado en infra/.env.runtime (no versionado)."
