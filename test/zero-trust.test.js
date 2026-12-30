// Pruebas de aceptación del Checkpoint 2. Generan SUS PROPIAS claves temporales (no usan keys/).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { SignJWT, importPKCS8 } from 'jose';
import { createAuthApp } from '../auth-service/src/app.js';
import { createResourceApp } from '../resource-service/src/app.js';

const USERS = join(dirname(fileURLToPath(import.meta.url)), '..', 'config', 'users.json');
const quiet = { log: () => {}, audit: () => {} };
const ISS = 'https://auth.test';
const b64url = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const pemOpts = { publicKeyEncoding: { type: 'spki', format: 'pem' }, privateKeyEncoding: { type: 'pkcs8', format: 'pem' } };

let dir, servers = [], auth, resA, resB, password, keys, otherKeys;

function listen(app) {
  return new Promise((resolve) => {
    const s = app.listen(0, () => { servers.push(s); resolve(`http://127.0.0.1:${s.address().port}`); });
  });
}
const post = (url, body) => fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
const get = (url, token) => fetch(url, { headers: token ? { authorization: `Bearer ${token}` } : {} });

async function login(audience) {
  const r = await post(`${auth}/login`, { username: 'ana', password, audience });
  assert.equal(r.status, 200);
  return (await r.json()).access_token;
}
async function sign({ privatePem, alg = 'ES256', aud = 'resource-a', iss = ISS, exp = '5m', extra = {} }) {
  const key = await importPKCS8(privatePem, alg);
  return new SignJWT(extra).setProtectedHeader({ alg, typ: 'JWT' }).setIssuer(iss).setAudience(aud)
    .setSubject('ana').setIssuedAt().setExpirationTime(exp).sign(key);
}
async function reason(res) { return (await res.json()).reason; }

before(async () => {
  dir = mkdtempSync(join(tmpdir(), 'zt-'));
  keys = generateKeyPairSync('ec', { namedCurve: 'P-256', ...pemOpts });
  otherKeys = generateKeyPairSync('ec', { namedCurve: 'P-256', ...pemOpts }); // par del "atacante"
  writeFileSync(join(dir, 'priv.pem'), keys.privateKey);
  writeFileSync(join(dir, 'pub.pem'), keys.publicKey);
  password = randomBytes(12).toString('hex'); // contraseña aleatoria por corrida: nada hardcodeado

  const common = { JWT_ALG: 'ES256', TOKEN_ISSUER: ISS };
  auth = await listen(await createAuthApp({
    ...common, PRIVATE_KEY_PATH: join(dir, 'priv.pem'), ALLOWED_AUDIENCES: 'resource-a,resource-b',
    USERS_FILE: USERS, MFA_SIMULATION_CODE: 'x'.repeat(6), DEMO_PASSWORD: password, TOKEN_TTL_SECONDS: '300',
  }, quiet));
  const res = (aud) => ({ ...common, PUBLIC_KEY_PATH: join(dir, 'pub.pem'), RESOURCE_AUDIENCE: aud, EXPOSE_REJECTION_REASON: 'true' });
  resA = await listen(await createResourceApp(res('resource-a'), quiet));
  resB = await listen(await createResourceApp(res('resource-b'), quiet));
});

after(() => { servers.forEach((s) => s.close()); rmSync(dir, { recursive: true, force: true }); });

test('camino feliz: token emitido para A es aceptado por A', async () => {
  const token = await login('resource-a');
  const r = await get(`${resA}/api/me`, token);
  assert.equal(r.status, 200);
  const body = await r.json();
  assert.equal(body.aud, 'resource-a');
  assert.equal(body.iss, ISS);
});

test('el token trae iss, aud, exp y se firma con ES256', async () => {
  const token = await login('resource-a');
  const [h, p] = token.split('.').slice(0, 2).map((x) => JSON.parse(Buffer.from(x, 'base64url')));
  assert.equal(h.alg, 'ES256');
  assert.equal(p.iss, ISS); assert.equal(p.aud, 'resource-a');
  assert.ok(p.exp > p.iat && p.exp - p.iat <= 300);
});

test('login: credenciales inválidas -> 401; audiencia desconocida -> 400', async () => {
  assert.equal((await post(`${auth}/login`, { username: 'ana', password: 'mal', audience: 'resource-a' })).status, 401);
  assert.equal((await post(`${auth}/login`, { username: 'ana', password, audience: 'otro' })).status, 400);
});

test('sin token -> 401', async () => {
  const r = await get(`${resA}/api/me`);
  assert.equal(r.status, 401);
  assert.equal(await reason(r), 'MISSING_TOKEN');
});

test('AUDIENCIA: token válido de A es rechazado por B con 401', async () => {
  const token = await login('resource-a');
  assert.equal((await get(`${resA}/api/me`, token)).status, 200);
  const r = await get(`${resB}/api/me`, token);
  assert.equal(r.status, 401);
  assert.equal(await reason(r), 'AUDIENCE_MISMATCH');
});

test('ALG NONE: token sin firma con alg:none es rechazado explícitamente', async () => {
  const now = Math.floor(Date.now() / 1000);
  const payload = { iss: ISS, aud: 'resource-a', sub: 'ana', iat: now, exp: now + 300 };
  const none = `${b64url({ alg: 'none', typ: 'JWT' })}.${b64url(payload)}.`;
  const r = await get(`${resA}/api/me`, none);
  assert.equal(r.status, 401);
  assert.equal(await reason(r), 'ALG_NOT_ALLOWED');
});

test('ALG NONE: tomar un token legítimo y solo cambiar el header a none también falla', async () => {
  const [, payload] = (await login('resource-a')).split('.');
  const r = await get(`${resA}/api/me`, `${b64url({ alg: 'none', typ: 'JWT' })}.${payload}.`);
  assert.equal(r.status, 401);
  assert.equal(await reason(r), 'ALG_NOT_ALLOWED');
});

test('CONFUSIÓN DE ALGORITMO: HS256 firmado con la clave pública como secreto es rechazado', async () => {
  const secret = new TextEncoder().encode(keys.publicKey);
  const token = await new SignJWT({}).setProtectedHeader({ alg: 'HS256' }).setIssuer(ISS)
    .setAudience('resource-a').setSubject('ana').setExpirationTime('5m').sign(secret);
  const r = await get(`${resA}/api/me`, token);
  assert.equal(r.status, 401);
  assert.equal(await reason(r), 'ALG_NOT_ALLOWED');
});

test('PAYLOAD ALTERADO: cambiar el sub invalida la firma', async () => {
  const [h, , s] = (await login('resource-a')).split('.');
  const now = Math.floor(Date.now() / 1000);
  const forged = b64url({ iss: ISS, aud: 'resource-a', sub: 'admin', iat: now, exp: now + 300 });
  const r = await get(`${resA}/api/me`, `${h}.${forged}.${s}`);
  assert.equal(r.status, 401);
  assert.equal(await reason(r), 'BAD_SIGNATURE');
});

test('FIRMA AJENA: token firmado con otra clave privada es rechazado', async () => {
  const token = await sign({ privatePem: otherKeys.privateKey });
  const r = await get(`${resA}/api/me`, token);
  assert.equal(r.status, 401);
  assert.equal(await reason(r), 'BAD_SIGNATURE');
});

test('EXPIRADO: token con exp en el pasado es rechazado', async () => {
  const token = await sign({ privatePem: keys.privateKey, exp: Math.floor(Date.now() / 1000) - 3600 });
  const r = await get(`${resA}/api/me`, token);
  assert.equal(r.status, 401);
  assert.equal(await reason(r), 'TOKEN_EXPIRED');
});

test('EMISOR: iss distinto es rechazado aunque la firma sea válida', async () => {
  const token = await sign({ privatePem: keys.privateKey, iss: 'https://evil.example' });
  const r = await get(`${resA}/api/me`, token);
  assert.equal(r.status, 401);
  assert.equal(await reason(r), 'ISSUER_MISMATCH');
});

test('SIN exp: un token que nunca vence es rechazado', async () => {
  const key = await importPKCS8(keys.privateKey, 'ES256');
  const token = await new SignJWT({}).setProtectedHeader({ alg: 'ES256' }).setIssuer(ISS)
    .setAudience('resource-a').setSubject('ana').sign(key);
  assert.equal((await get(`${resA}/api/me`, token)).status, 401);
});

test('basura en el header Authorization -> 401', async () => {
  assert.equal((await get(`${resA}/api/me`, 'esto.no.es.un.jwt')).status, 401);
  assert.equal((await get(`${resA}/api/me`, 'x')).status, 401);
});

test('en producción (sin EXPOSE_REJECTION_REASON) el 401 no revela el motivo', async () => {
  const app = await createResourceApp({
    JWT_ALG: 'ES256', TOKEN_ISSUER: ISS, PUBLIC_KEY_PATH: join(dir, 'pub.pem'), RESOURCE_AUDIENCE: 'resource-a',
  }, quiet);
  const url = await listen(app);
  const r = await get(`${url}/api/me`, 'x');
  assert.equal(r.status, 401);
  assert.deepEqual(await r.json(), { error: 'unauthorized' });
});

test('RS256 también funciona (3072 bits) y el validador exige el algoritmo configurado', async () => {
  const rsa = generateKeyPairSync('rsa', { modulusLength: 3072, ...pemOpts });
  writeFileSync(join(dir, 'rsa-priv.pem'), rsa.privateKey);
  writeFileSync(join(dir, 'rsa-pub.pem'), rsa.publicKey);
  const a = await listen(await createAuthApp({
    JWT_ALG: 'RS256', TOKEN_ISSUER: ISS, PRIVATE_KEY_PATH: join(dir, 'rsa-priv.pem'),
    ALLOWED_AUDIENCES: 'resource-a', USERS_FILE: USERS, MFA_SIMULATION_CODE: 'x'.repeat(6), DEMO_PASSWORD: password,
  }, quiet));
  const rs = await listen(await createResourceApp({
    JWT_ALG: 'RS256', TOKEN_ISSUER: ISS, PUBLIC_KEY_PATH: join(dir, 'rsa-pub.pem'),
    RESOURCE_AUDIENCE: 'resource-a', EXPOSE_REJECTION_REASON: 'true',
  }, quiet));
  const token = (await (await post(`${a}/login`, { username: 'ana', password, audience: 'resource-a' })).json()).access_token;
  assert.equal((await get(`${rs}/api/me`, token)).status, 200);
  // un token ES256 válido (de otro emisor) no pasa en un validador RS256
  const es = await sign({ privatePem: keys.privateKey });
  const r = await get(`${rs}/api/me`, es);
  assert.equal(r.status, 401);
  assert.equal(await reason(r), 'ALG_NOT_ALLOWED');
});

test('arranque seguro: falta de variables o algoritmo inválido hace fallar el servicio', async () => {
  await assert.rejects(() => createAuthApp({}), /Falta la variable/);
  await assert.rejects(() => createResourceApp({ JWT_ALG: 'HS256' }), /JWT_ALG/);
  await assert.rejects(() => createResourceApp({ JWT_ALG: 'none' }), /JWT_ALG/);
});
