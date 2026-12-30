// Prueba de PUNTA A PUNTA con los PROCESOS REALES (server.js de auth y de resource) en procesos separados,
// PostgreSQL real y Vault simulado. Valida el cableado completo: variables de entorno, arranque, fail-closed, JIT,
// contexto de red, revocación de lease y cierre ordenado. Requiere TEST_PG_ADMIN_URL (si no, se omite).
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import net from 'node:net';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { startMockVault } from './helpers/mock-vault.js';
import { createPgFixture, pgAvailable } from './helpers/pg-fixture.js';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const freePort = () => new Promise((res) => { const s = net.createServer().listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => res(p)); }); });
const pem = { publicKeyEncoding: { type: 'spki', format: 'pem' }, privateKeyEncoding: { type: 'pkcs8', format: 'pem' } };
const oneLine = (p) => p.trim().replace(/\n/g, '\\n');   // como se guarda una clave en un archivo de variables de entorno

function run(script, env) {
  const child = spawn(process.execPath, [join(ROOT, script)], { env: { PATH: process.env.PATH, ...env }, cwd: ROOT });
  const out = []; let buf = '';
  child.stdout.on('data', (d) => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { out.push(buf.slice(0, i)); buf = buf.slice(i + 1); } });
  child.stderr.on('data', (d) => out.push(`[stderr] ${d}`));
  const exited = new Promise((r) => child.on('exit', (code, sig) => r({ code, sig })));
  return { child, out, exited, ready: async (needle, ms = 8000) => { for (const t = Date.now(); Date.now() - t < ms;) { if (out.some((l) => l.includes(needle))) return true; await wait(50); } return false; } };
}

describe('E2E con procesos reales', { skip: !pgAvailable() && 'definí TEST_PG_ADMIN_URL (y tené psql)' }, () => {
  let fx, vault, token, K, ports, procs = [], password, mfa, common, resEnv;
  before(async () => {
    fx = await createPgFixture(); token = randomBytes(8).toString('hex');
    vault = await startMockVault({ pgConfig: fx.vaultAdminConfig, token, ttlSeconds: 4 });
    K = generateKeyPairSync('ec', { namedCurve: 'P-256', ...pem });
    ports = { auth: await freePort(), res: await freePort(), restricted: await freePort(), dead: await freePort() };
    password = randomBytes(8).toString('hex'); mfa = randomBytes(3).toString('hex');
    common = { JWT_ALG: 'ES256', TOKEN_ISSUER: 'https://auth.e2e' };
    resEnv = { ...common, RESOURCE_AUDIENCE: 'resource-a', PUBLIC_KEY_PEM: oneLine(K.publicKey), VAULT_ADDR: vault.url, VAULT_TOKEN: token,
      ...fx.appEnv, ALLOWED_CIDRS: '127.0.0.0/8,::1/128', EXPOSE_REJECTION_REASON: 'true', LEASE_RENEW_FRACTION: '0.5' };
  });
  after(async () => { procs.forEach((p) => p.child.kill('SIGKILL')); await vault?.close(); await fx?.drop(); });
  const start = (script, env) => { const p = run(script, env); procs.push(p); return p; };
  const post = (url, body, t) => fetch(url, { method: 'POST', headers: { 'content-type': 'application/json', ...(t ? { authorization: `Bearer ${t}` } : {}) }, body: JSON.stringify(body) });

  test('FAIL-CLOSED real: con Vault inalcanzable, el resource-service TERMINA con código 1 y no escucha', async () => {
    const p = start('src/resource-service/server.js', { ...resEnv, PORT: String(ports.dead), VAULT_ADDR: 'http://127.0.0.1:1' });
    const { code } = await p.exited;
    assert.equal(code, 1); assert.ok(p.out.some((l) => l.includes('startup.aborted')));
    assert.ok(!p.out.some((l) => l.includes('"event":"listening"')));
  });

  test('FAIL-CLOSED real: sin VAULT_TOKEN tampoco arranca', async () => {
    const { VAULT_TOKEN, ...noToken } = resEnv;
    const p = start('src/resource-service/server.js', { ...noToken, PORT: String(ports.dead) });
    assert.equal((await p.exited).code, 1);
  });

  test('flujo completo: login -> 403 -> elevación JIT -> 200 con usuario efímero -> IP no permitida 403 -> revocación -> 200 -> SIGTERM revoca el lease', async () => {
    const auth = start('src/auth-service/server.js', { ...common, PORT: String(ports.auth), PRIVATE_KEY_PEM: oneLine(K.privateKey), ALLOWED_AUDIENCES: 'resource-a',
      USERS_FILE: join(ROOT, 'config', 'users.json'), DEMO_PASSWORD: password, MFA_SIMULATION_CODE: mfa, JIT_TTL_SECONDS: '900' });
    const res = start('src/resource-service/server.js', { ...resEnv, PORT: String(ports.res) });
    const restricted = start('src/resource-service/server.js', { ...resEnv, PORT: String(ports.restricted), ALLOWED_CIDRS: '203.0.113.0/24' });
    assert.ok(await auth.ready('escuchando'), 'auth no arrancó'); assert.ok(await res.ready('"event":"listening"'), `resource no arrancó: ${res.out.join('\n')}`); assert.ok(await restricted.ready('"event":"listening"'));
    const A = `http://127.0.0.1:${ports.auth}`, R = `http://127.0.0.1:${ports.res}`, X = `http://127.0.0.1:${ports.restricted}`;

    assert.equal((await fetch(`${R}/ready`)).status, 200);
    const base = (await (await post(`${A}/login`, { username: 'ana', password, audience: 'resource-a' })).json()).access_token;
    assert.equal((await fetch(`${R}/api/db/whoami`, { headers: { authorization: `Bearer ${base}` } })).status, 403);            // sin elevación
    const jit = (await (await post(`${A}/auth/elevate`, { role: 'records-admin', justification: 'Prueba e2e de punta a punta, ticket QA-500', mfa_code: mfa }, base)).json()).access_token;
    const ok = await fetch(`${R}/api/db/whoami`, { headers: { authorization: `Bearer ${jit}` } });
    assert.equal(ok.status, 200); const body = await ok.json(); assert.match(body.db_user, /^v-token-backend-s-/);
    assert.equal((await fetch(`${X}/api/db/whoami`, { headers: { authorization: `Bearer ${jit}` } })).status, 403);               // contexto de red
    assert.equal((await fetch(`${R}/api/me`)).status, 401);                                                                       // sin token

    await vault.revokeAll();                                                                                                       // el admin revoca los leases
    const again = await fetch(`${R}/api/db/whoami`, { headers: { authorization: `Bearer ${jit}` } });
    assert.equal(again.status, 200); assert.notEqual((await again.json()).db_user, body.db_user);                                  // continuidad sin reinicio
    assert.ok(res.out.some((l) => l.includes('rotation.done')));

    res.child.kill('SIGTERM'); restricted.child.kill('SIGTERM');
    await res.exited; await restricted.exited;
    assert.equal(vault.stats().active, 0, 'al cerrar, los leases deben quedar revocados');
    auth.child.kill('SIGTERM');
  });
});
