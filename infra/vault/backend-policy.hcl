# Política de Vault para el BACKEND: solo puede pedir credenciales de ESE rol y revocar leases.
# No puede leer otros secretos, ni administrar Vault.
path "database/creds/backend-service-role" {
  capabilities = ["read"]
}
path "sys/leases/revoke" {
  capabilities = ["update"]
}
path "sys/leases/renew" {
  capabilities = ["update"]
}
