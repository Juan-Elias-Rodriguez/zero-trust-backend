// Adaptador de HashiCorp Vault (Database Secrets Engine) sobre la API HTTP. Sin dependencias externas.
// Todos los endpoints y nombres vienen de variables de entorno (nada de URLs fijas en el código).
import { SecretsUnavailableError } from './secrets-provider.js';

const LOOPBACK = new Set(['localhost', '127.0.0.1', '[::1]', '::1', 'vault']); // 'vault' = nombre del servicio en docker compose

function need(env, name) {
  const v = env[name];
  if (!v) throw new SecretsUnavailableError(`Falta la variable de entorno ${name}: el backend no arranca sin origen de secretos (fail-closed)`);
  return v;
}

export function createVaultProvider(env = process.env, { fetchImpl = globalThis.fetch, log = () => {} } = {}) {
  const addr = need(env, 'VAULT_ADDR');
  const token = need(env, 'VAULT_TOKEN');           // lo inyecta Doppler (o infra/.env.resource en local); nunca está en el repo
  const mount = env.VAULT_DB_MOUNT || 'database';
  const role = env.VAULT_DB_ROLE || 'backend-service-role';
  const timeoutMs = Number(env.VAULT_TIMEOUT_MS) || 3000;

  let url;
  try { url = new URL(addr); } catch { throw new SecretsUnavailableError('VAULT_ADDR no es una URL válida'); }
  // Un token de Vault viaja en cada pedido: sin TLS solo se tolera en loopback / red interna de compose.
  if (url.protocol !== 'https:' && !LOOPBACK.has(url.hostname) && env.VAULT_ALLOW_HTTP !== 'true') {
    throw new SecretsUnavailableError('VAULT_ADDR debe ser https (http solo para localhost o con VAULT_ALLOW_HTTP=true)');
  }
  const base = url.origin;

  async function call(method, path, body) {
    let res;
    try {
      res = await fetchImpl(`${base}/v1/${path}`, {
        method,
        headers: { 'X-Vault-Token': token, ...(body ? { 'content-type': 'application/json' } : {}) },
        body: body ? JSON.stringify(body) : undefined,
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch (err) {
      // Mensaje genérico: jamás incluimos headers (token) ni cuerpo en errores/logs.
      throw new SecretsUnavailableError(`No se pudo contactar a Vault (${err?.name || 'error de red'})`, { cause: err });
    }
    if (!res.ok) throw new SecretsUnavailableError(`Vault respondió HTTP ${res.status} en ${method} ${path}`);
    return res.status === 204 ? null : res.json();
  }

  return {
    name: 'vault',
    async getDatabaseCredentials() {
      log({ event: 'vault.creds.requested', role });
      const body = await call('GET', `${mount}/creds/${role}`);
      const d = body?.data;
      const lease = Number(body?.lease_duration);
      if (typeof d?.username !== 'string' || typeof d?.password !== 'string' || !d.username || !d.password ||
          typeof body?.lease_id !== 'string' || !(lease > 0)) {
        throw new SecretsUnavailableError('Respuesta de Vault inválida (faltan username, password, lease_id o lease_duration)');
      }
      log({ event: 'vault.creds.received', username: d.username, lease_id: body.lease_id, lease_duration_s: lease });
      return { username: d.username, password: d.password, leaseId: body.lease_id, leaseDurationSeconds: lease };
    },
    async revokeLease(leaseId) {
      try {
        await call('PUT', 'sys/leases/revoke', { lease_id: leaseId });
        log({ event: 'vault.lease.revoked', lease_id: leaseId });
      } catch (err) {
        log({ event: 'vault.lease.revoke_failed', lease_id: leaseId, error: err.message }); // el TTL lo vencerá igual
      }
    },
  };
}
