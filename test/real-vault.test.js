// Prueba OPCIONAL contra tu stack REAL (Docker Compose + Vault + PostgreSQL). Se omite si no hay infra/.env.
// Cómo correrla:  1) docker compose -f infra/docker-compose.yml up -d   2) bash infra/setup-vault.sh --test-role   3) npm run test:real-vault
// Usa el rol backend-test-role (TTL 6 s, Max TTL 30 s) para poder observar rotaciones completas en pocos segundos.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createVaultProvider } from '../src/resource-service/secrets/vault-provider.js';
import { createDbManager, defaultPoolFactory } from '../src/resource-service/secrets/db-manager.js';

const rootToken = process.env.VAULT_DEV_ROOT_TOKEN;
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const env = {
  VAULT_ADDR: process.env.VAULT_ADDR || 'http://127.0.0.1:8200', VAULT_TOKEN: rootToken,
  VAULT_DB_ROLE: 'backend-test-role', DB_HOST: process.env.DB_HOST || '127.0.0.1', DB_PORT: process.env.DB_PORT || '5432', DB_NAME: process.env.DB_NAME || 'appdb',
};

test('Vault REAL + PostgreSQL REAL: rotación proactiva, revocación manual y recuperación', { skip: !rootToken && 'sin infra/.env (stack real no configurado)', timeout: 60_000 }, async () => {
  const logs = []; const log = (e) => { logs.push(e); console.log(JSON.stringify({ svc: 'backend', ...e })); };
  const m = createDbManager({ provider: createVaultProvider(env, { log }), poolFactory: defaultPoolFactory(env, log), log, renewAtFraction: 0.5, retryMs: 500, maxRetryMs: 2000 });
  await m.start();

  // 1) Rotación proactiva: durante ~14 s (más de dos TTL) ninguna consulta debe fallar y el usuario debe cambiar
  const first = m.health().db_user; const seen = new Set(); let failures = 0;
  for (const end = Date.now() + 14_000; Date.now() < end; await wait(150)) {
    try { seen.add((await m.query('SELECT current_user AS u')).rows[0].u); } catch { failures++; }
  }
  assert.equal(failures, 0); assert.ok(seen.size >= 2, `usuarios vistos: ${[...seen]}`);
  assert.equal((await m.query('SELECT 1 FROM pg_roles WHERE rolname = $1', [first])).rowCount, 0, 'el usuario viejo debe haber sido borrado por Vault');

  // 2) Revocación manual de TODOS los leases del rol, como un administrador de seguridad
  const before = m.health().db_user;
  const rev = await fetch(`${env.VAULT_ADDR}/v1/sys/leases/revoke-prefix/database/creds/backend-test-role`, { method: 'PUT', headers: { 'X-Vault-Token': rootToken } });
  assert.ok(rev.status === 204 || rev.status === 200, `revoke-prefix devolvió ${rev.status}`);
  const after = (await m.query('SELECT current_user AS u')).rows[0].u;   // debe recuperarse sola
  assert.notEqual(after, before);
  assert.ok(logs.some((e) => e.event === 'db.auth_failure') && logs.some((e) => e.event === 'rotation.done' && e.reason === 'auth-failure'));
  await m.stop();
});
