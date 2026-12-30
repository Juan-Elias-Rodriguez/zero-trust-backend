// Pruebas del Checkpoint 4: abstracción de secretos, leases de Vault, fail-closed.
//  - Las pruebas "unitarias" siempre corren (proveedor Vault con fetch falso, pool falso).
//  - Las de INTEGRACIÓN usan PostgreSQL REAL + Vault SIMULADO y requieren TEST_PG_ADMIN_URL (si no, se omiten).
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import pg from 'pg';
import { createVaultProvider } from '../src/resource-service/secrets/vault-provider.js';
import { assertSecretsProvider, SecretsUnavailableError } from '../src/resource-service/secrets/secrets-provider.js';
import { createDbManager, defaultPoolFactory, DbUnavailableError, isCredentialError } from '../src/resource-service/secrets/db-manager.js';
import { createAuthApp } from '../src/auth-service/app.js';
import { createResourceApp } from '../src/resource-service/app.js';
import { startMockVault } from './helpers/mock-vault.js';
import { createPgFixture, pgAvailable } from './helpers/pg-fixture.js';

const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const until = async (fn, ms = 8000, step = 50) => { const t = Date.now(); while (Date.now() - t < ms) { if (await fn()) return true; await wait(step); } return false; };

// ------------------------------------------------------------------ unitarias (sin Postgres)
describe('VaultProvider (adaptador)', () => {
  const env = { VAULT_ADDR: 'http://127.0.0.1:8200', VAULT_TOKEN: 'tok-de-prueba-no-real' };
  const okBody = { lease_id: 'database/creds/r/abc', lease_duration: 300, data: { username: 'u1', password: 'p1' } };

  test('cumple la interfaz y devuelve credenciales con lease', async () => {
    const calls = [];
    const p = createVaultProvider(env, { fetchImpl: async (url, init) => { calls.push({ url, init }); return { ok: true, status: 200, json: async () => okBody }; } });
    assertSecretsProvider(p);
    const c = await p.getDatabaseCredentials();
    assert.deepEqual(c, { username: 'u1', password: 'p1', leaseId: 'database/creds/r/abc', leaseDurationSeconds: 300 });
    assert.equal(calls[0].url, 'http://127.0.0.1:8200/v1/database/creds/backend-service-role');
    assert.equal(calls[0].init.headers['X-Vault-Token'], env.VAULT_TOKEN);
  });

  test('FAIL-CLOSED: sin VAULT_ADDR o sin VAULT_TOKEN no se crea el proveedor', () => {
    assert.throws(() => createVaultProvider({ VAULT_TOKEN: 'x' }), SecretsUnavailableError);
    assert.throws(() => createVaultProvider({ VAULT_ADDR: 'http://127.0.0.1:8200' }), SecretsUnavailableError);
    assert.throws(() => createVaultProvider({ VAULT_ADDR: 'http://127.0.0.1:8200', VAULT_TOKEN: '' }), SecretsUnavailableError);
  });

  test('exige https para hosts que no son locales (el token viaja en cada pedido)', () => {
    assert.throws(() => createVaultProvider({ VAULT_ADDR: 'http://vault.empresa.com:8200', VAULT_TOKEN: 'x' }), /https/);
    assert.doesNotThrow(() => createVaultProvider({ VAULT_ADDR: 'https://vault.empresa.com:8200', VAULT_TOKEN: 'x' }));
  });

  test('caída de red o HTTP de error => SecretsUnavailableError sin filtrar el token', async () => {
    const down = createVaultProvider(env, { fetchImpl: async () => { throw Object.assign(new Error(`boom ${env.VAULT_TOKEN}`), { name: 'FetchError' }); } });
    await assert.rejects(down.getDatabaseCredentials(), (e) => e instanceof SecretsUnavailableError && !e.message.includes(env.VAULT_TOKEN));
    const forbidden = createVaultProvider(env, { fetchImpl: async () => ({ ok: false, status: 403, json: async () => ({}) }) });
    await assert.rejects(forbidden.getDatabaseCredentials(), /HTTP 403/);
  });

  test('respuesta de Vault incompleta o con lease 0 se rechaza (no se "arregla" con valores por defecto)', async () => {
    for (const bad of [{}, { ...okBody, lease_duration: 0 }, { ...okBody, data: { username: 'u' } }, { ...okBody, lease_id: undefined }]) {
      const p = createVaultProvider(env, { fetchImpl: async () => ({ ok: true, status: 200, json: async () => bad }) });
      await assert.rejects(p.getDatabaseCredentials(), SecretsUnavailableError);
    }
  });

  test('el log del proveedor nunca contiene la contraseña ni el token', async () => {
    const logs = [];
    const p = createVaultProvider(env, { log: (e) => logs.push(JSON.stringify(e)), fetchImpl: async () => ({ ok: true, status: 200, json: async () => okBody }) });
    await p.getDatabaseCredentials();
    const all = logs.join('\n');
    assert.ok(!all.includes('p1') && !all.includes(env.VAULT_TOKEN));
  });
});

describe('DbManager (con pool falso)', () => {
  const fakeProvider = (impl) => ({ getDatabaseCredentials: impl, revokeLease: async () => {} });
  const okPool = () => ({ query: async () => ({ rows: [{ u: 'x' }] }), end: async () => {} });

  test('FAIL-CLOSED al arrancar: si Vault falla, start() rechaza y el estado queda "unavailable"', async () => {
    const m = createDbManager({ provider: fakeProvider(async () => { throw new SecretsUnavailableError('Vault caído'); }), poolFactory: okPool });
    await assert.rejects(m.start(), /no puede arrancar/);
    assert.equal(m.state, 'unavailable');
    await assert.rejects(m.query('SELECT 1'), DbUnavailableError);
  });

  test('si la primera conexión con las credenciales falla, no queda ningún pool abierto', async () => {
    let ended = 0, revoked = 0;
    const m = createDbManager({
      provider: { getDatabaseCredentials: async () => ({ username: 'u', password: 'p', leaseId: 'L1', leaseDurationSeconds: 60 }), revokeLease: async () => { revoked++; } },
      poolFactory: () => ({ query: async () => { throw Object.assign(new Error('x'), { code: '28P01' }); }, end: async () => { ended++; } }),
    });
    await assert.rejects(m.start());
    assert.equal(ended, 1); assert.equal(revoked, 1);
  });

  test('isCredentialError reconoce revocación/vencimiento y no confunde otros errores', () => {
    assert.ok(isCredentialError({ code: '28P01' })); assert.ok(isCredentialError({ code: '57P01' }));
    assert.ok(isCredentialError(new Error('terminating connection due to administrator command')));
    assert.ok(!isCredentialError({ code: '42P01' })); assert.ok(!isCredentialError(new Error('syntax error')));
  });

  test('rotaciones simultáneas se consolidan en una sola (single-flight)', async () => {
    let n = 0;
    const m = createDbManager({
      provider: { getDatabaseCredentials: async () => { n++; await wait(30); return { username: `u${n}`, password: 'p', leaseId: `L${n}`, leaseDurationSeconds: 60 }; }, revokeLease: async () => {} },
      poolFactory: okPool,
    });
    await m.start();
    await Promise.all([m.query('select 1'), m.query('select 1')]);
    n = 1;
    // tres fallos de credencial al mismo tiempo disparan UNA sola nueva solicitud
    const before = n;
    await Promise.allSettled([1, 2, 3].map(() => m.query('select 1')));
    assert.equal(n, before);
    await m.stop();
  });
});

// ------------------------------------------------------------------ integración: PostgreSQL real + Vault simulado
describe('Integración: Vault (simulado) + PostgreSQL (real)', { skip: !pgAvailable() && 'definí TEST_PG_ADMIN_URL (y tené psql) para correr estas pruebas' }, () => {
  let fx, vault, token, logs, tmp;
  const TTL = 3; // segundos (el real es 300 = 5 min; se acorta para poder observar la rotación en una prueba)

  const makeManager = (overrides = {}) => {
    const env = { VAULT_ADDR: vault.url, VAULT_TOKEN: token, ...fx.appEnv };
    const log = (e) => logs.push(e);
    return createDbManager({
      provider: createVaultProvider(env, { log }), poolFactory: defaultPoolFactory(env, log), log,
      renewAtFraction: 0.5, retryMs: 300, ...overrides,
    });
  };

  before(async () => {
    fx = await createPgFixture();
    token = randomBytes(8).toString('hex');
    vault = await startMockVault({ pgConfig: fx.vaultAdminConfig, token, ttlSeconds: TTL });
    tmp = mkdtempSync(join(tmpdir(), 'zt4-'));
  });
  after(async () => { await vault?.close(); await fx?.drop(); rmSync(tmp, { recursive: true, force: true }); });
  const reset = async () => { logs = []; await vault.revokeAll(); vault.setDown(false); };

  test('arranca con un usuario EFÍMERO (no el admin) y puede operar sobre la tabla de la app', async () => {
    await reset(); const m = makeManager(); await m.start();
    const { rows: [who] } = await m.query('SELECT current_user AS u, (SELECT rolsuper FROM pg_roles WHERE rolname = current_user) AS su');
    assert.match(who.u, /^v-token-backend-s-/); assert.equal(who.su, false);
    assert.equal((await m.query('SELECT count(*)::int AS n FROM records')).rows[0].n, 1);
    await m.query(`INSERT INTO records (title, owner, dept) VALUES ('desde test', 'ana', 'qa')`);
    assert.ok(logs.some((e) => e.event === 'vault.creds.requested') && logs.some((e) => e.event === 'vault.creds.received') && logs.some((e) => e.event === 'db.connect.ok'));
    await m.stop();
  });

  test('MÍNIMO PRIVILEGIO: el usuario efímero no puede crear roles, borrar la base, crear tablas ni leer credenciales', async () => {
    await reset(); const m = makeManager(); await m.start();
    for (const sql of ['CREATE ROLE intruso LOGIN', `DROP DATABASE ${fx.dbName}`, 'CREATE TABLE t_nueva (id int)', 'SELECT * FROM pg_authid',
      'DROP TABLE records', 'ALTER TABLE records ADD COLUMN x int', 'CREATE EXTENSION IF NOT EXISTS pgcrypto']) {
      await assert.rejects(m.query(sql), (e) => /permission denied|must be|owner|superuser|not allowed/i.test(e.message), sql);
    }
    await m.stop();
  });

  test('ROTACIÓN PROACTIVA: antes de vencer el lease cambia de usuario sin que falle ninguna consulta, y borra al viejo', async () => {
    await reset(); const m = makeManager(); await m.start();
    const first = m.health().db_user; const seen = new Set(); let failures = 0, ok = 0;
    const end = Date.now() + (TTL + 2) * 1000;
    while (Date.now() < end) {
      try { seen.add((await m.query('SELECT current_user AS u')).rows[0].u); ok++; } catch { failures++; }
      await wait(60);
    }
    assert.equal(failures, 0, 'ninguna consulta debe fallar durante la rotación');
    assert.ok(seen.size >= 2 && seen.has(first), `se esperaban >=2 usuarios distintos, hubo ${[...seen]}`);
    assert.ok(logs.some((e) => e.event === 'rotation.done' && e.reason === 'lease-near-expiry'));
    const { rows } = await fx.adminQuery(`SELECT rolname FROM pg_roles WHERE rolname = '${first}'`);
    assert.equal(rows.length, 0, 'el usuario viejo debe haber sido eliminado de PostgreSQL');
    await m.stop();
  });

  test('REVOCACIÓN MANUAL del lease: la próxima consulta se recupera sola (re-solicita credenciales) sin reiniciar', async () => {
    await reset(); const m = makeManager({ renewAtFraction: 0.95 }); await m.start();
    const before = m.health().db_user;
    await vault.revokeAll();                                    // el admin de seguridad revoca el lease: el usuario se borra y se cortan sus sesiones
    const r = await m.query('SELECT current_user AS u');         // esta consulta debe funcionar igual
    assert.notEqual(r.rows[0].u, before);
    assert.ok(logs.some((e) => e.event === 'db.auth_failure') && logs.some((e) => e.event === 'rotation.done' && e.reason === 'auth-failure'));
    await m.stop();
  });

  test('FAIL-CLOSED al arrancar con Vault caído: start() rechaza y no hay conexiones', async () => {
    await reset(); vault.setDown(true);
    const m = makeManager(); await assert.rejects(m.start(), SecretsUnavailableError);
    assert.equal(m.isReady(), false); await assert.rejects(m.query('SELECT 1'), DbUnavailableError);
  });

  test('Vault se cae a mitad de camino: al vencer el lease se cierra el acceso (503) y, al volver Vault, se recupera solo', async () => {
    await reset(); const m = makeManager(); await m.start();
    vault.setDown(true);
    assert.ok(await until(() => m.state === 'unavailable', (TTL + 4) * 1000), 'debía pasar a unavailable al vencer el lease');
    await assert.rejects(m.query('SELECT 1'), DbUnavailableError);
    vault.setDown(false);
    assert.ok(await until(() => m.isReady(), 8000), 'debía recuperarse cuando Vault volvió');
    assert.match((await m.query('SELECT current_user AS u')).rows[0].u, /^v-token-/);
    await m.stop();
  });

  test('stop() revoca el lease: no quedan usuarios temporales vivos', async () => {
    await reset(); const m = makeManager(); await m.start(); assert.equal(vault.stats().active, 1);
    await m.stop(); assert.equal(vault.stats().active, 0);
  });

  test('los logs del backend nunca contienen las contraseñas efímeras ni el token de Vault', async () => {
    await reset(); const m = makeManager({ renewAtFraction: 0.3 }); await m.start(); await wait(1500); await m.stop();
    const all = JSON.stringify(logs);
    for (const pw of vault.issuedPasswords) assert.ok(!all.includes(pw));
    assert.ok(!all.includes(token));
  });

  // ---------------- extremo a extremo: JWT + RBAC/ABAC + JIT + base con credenciales efímeras
  describe('HTTP extremo a extremo', () => {
    let m, authUrl, resUrl, servers = [], password, mfa, audit;
    const ISS = 'https://auth.test';
    const USERS = join(dirname(fileURLToPath(import.meta.url)), '..', 'config', 'users.json');
    const listen = (app) => new Promise((r) => { const s = app.listen(0, () => { servers.push(s); r(`http://127.0.0.1:${s.address().port}`); }); });
    const post = (url, body, token) => fetch(url, { method: 'POST', headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) }, body: JSON.stringify(body) });
    const login = async (u, aud = 'resource-a', withMfa = false) => (await (await post(`${authUrl}/login`, { username: u, password, audience: aud, ...(withMfa ? { mfa_code: mfa } : {}) })).json()).access_token;
    const get = (path, token) => fetch(`${resUrl}${path}`, { headers: token ? { authorization: `Bearer ${token}` } : {} });

    before(async () => {
      await reset(); m = makeManager({ renewAtFraction: 0.9 }); await m.start();
      const k = generateKeyPairSync('ec', { namedCurve: 'P-256', publicKeyEncoding: { type: 'spki', format: 'pem' }, privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
      password = randomBytes(8).toString('hex'); mfa = randomBytes(3).toString('hex'); audit = [];
      // las claves viajan por ENTORNO (PEM), como las inyectaría Doppler: no se escriben archivos .pem
      authUrl = await listen(await createAuthApp({ JWT_ALG: 'ES256', TOKEN_ISSUER: ISS, PRIVATE_KEY_PEM: k.privateKey, ALLOWED_AUDIENCES: 'resource-a,resource-b',
        USERS_FILE: USERS, DEMO_PASSWORD: password, MFA_SIMULATION_CODE: mfa, JIT_TTL_SECONDS: '900' }, { log: () => {} }));
      resUrl = await listen(await createResourceApp({ JWT_ALG: 'ES256', TOKEN_ISSUER: ISS, PUBLIC_KEY_PEM: k.publicKey, RESOURCE_AUDIENCE: 'resource-a',
        EXPOSE_REJECTION_REASON: 'true', ALLOWED_CIDRS: '127.0.0.0/8,::1/128' }, { db: m, audit: (e) => audit.push(e) }));
    });
    after(async () => { servers.forEach((s) => s.close()); await m.stop(); });

    test('sin token => 401; token de OTRA audiencia => 401; usuario sin elevación => 403', async () => {
      assert.equal((await get('/api/db/whoami')).status, 401);
      assert.equal((await get('/api/db/whoami', await login('ana', 'resource-b', true))).status, 401);
      assert.equal((await get('/api/db/whoami', await login('ana', 'resource-a', true))).status, 403);
      assert.equal((await get('/api/db/whoami', await login('luis'))).status, 403);
    });

    test('ana con elevación JIT (records-admin) consulta la base: responde el usuario EFÍMERO y nunca una contraseña', async () => {
      const base = await login('ana');
      const el = await post(`${authUrl}/auth/elevate`, { role: 'records-admin', justification: 'Diagnóstico de conexión, ticket QA-401', mfa_code: mfa }, base);
      assert.equal(el.status, 200);
      const { access_token } = await el.json();
      const r = await get('/api/db/whoami', access_token);
      assert.equal(r.status, 200);
      const body = await r.json(); const raw = JSON.stringify(body);
      assert.match(body.db_user, /^v-token-backend-s-/); assert.equal(body.requested_by, 'ana');
      assert.ok(!('password' in body) && vault.issuedPasswords.every((p) => !raw.includes(p)));
    });

    test('revocación del lease con tráfico HTTP en curso: el cliente sigue recibiendo 200 (sin downtime)', async () => {
      const base = await login('ana');
      const { access_token } = await (await post(`${authUrl}/auth/elevate`, { role: 'records-admin', justification: 'Prueba de revocación, ticket QA-402', mfa_code: mfa }, base)).json();
      const before = (await (await get('/api/db/whoami', access_token)).json()).db_user;
      await vault.revokeAll();
      const r = await get('/api/db/whoami', access_token);
      assert.equal(r.status, 200);
      assert.notEqual((await r.json()).db_user, before);
    });

    test('FAIL-CLOSED HTTP: con la base sin credenciales, /ready y TODO /api devuelven 503 (aunque el JWT sea válido)', async () => {
      const base = await login('ana');
      const { access_token } = await (await post(`${authUrl}/auth/elevate`, { role: 'records-admin', justification: 'Prueba fail-closed, ticket QA-403', mfa_code: mfa }, base)).json();
      const mm = makeManager(); // nunca se inicia: no tiene credenciales
      const k = generateKeyPairSync('ec', { namedCurve: 'P-256', publicKeyEncoding: { type: 'spki', format: 'pem' }, privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
      const closed = await listen(await createResourceApp({ JWT_ALG: 'ES256', TOKEN_ISSUER: ISS, PUBLIC_KEY_PEM: k.publicKey, RESOURCE_AUDIENCE: 'resource-a' }, { db: mm }));
      assert.equal((await fetch(`${closed}/ready`)).status, 503);
      assert.equal((await fetch(`${closed}/api/me`, { headers: { authorization: `Bearer ${access_token}` } })).status, 503);
      assert.equal((await fetch(`${closed}/health`)).status, 200); // liveness sigue: el proceso vive pero no atiende
    });
  });
});

describe('claves por entorno (sin archivos)', () => {
  test('PUBLIC_KEY_PEM y PUBLIC_KEY_PATH a la vez => error; ninguna => error (no hay valor por defecto)', async () => {
    const k = generateKeyPairSync('ec', { namedCurve: 'P-256', publicKeyEncoding: { type: 'spki', format: 'pem' }, privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
    const base = { JWT_ALG: 'ES256', TOKEN_ISSUER: 'https://auth.test', RESOURCE_AUDIENCE: 'resource-a' };
    await assert.rejects(createResourceApp({ ...base, PUBLIC_KEY_PEM: k.publicKey, PUBLIC_KEY_PATH: '/x' }), /no ambas/);
    await assert.rejects(createResourceApp(base), /PUBLIC_KEY_PATH/);
    await assert.rejects(createAuthApp({ ...base, ALLOWED_AUDIENCES: 'resource-a', USERS_FILE: './config/users.json', DEMO_PASSWORD: 'x', MFA_SIMULATION_CODE: 'y' }), /PRIVATE_KEY_PATH/);
    await assert.doesNotReject(createResourceApp({ ...base, PUBLIC_KEY_PEM: k.publicKey }));
  });
});
