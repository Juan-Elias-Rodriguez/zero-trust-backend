// Demo ejecutable: levanta emisor y dos resource servers con claves efímeras generadas en memoria
// y muestra qué acepta y qué rechaza cada uno. No necesita .env: la contraseña es aleatoria por corrida.
import { randomBytes } from 'node:crypto';
import { generateKeyPairSync } from 'node:crypto';
// Claves EFÍMERAS en memoria: nunca se escriben a disco ni se versionan (el repo no contiene ningún PEM).
const K = generateKeyPairSync('ec', { namedCurve: 'P-256', publicKeyEncoding: { type: 'spki', format: 'pem' }, privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
import { SignJWT } from 'jose';
import { createAuthApp } from '../src/auth-service/app.js';
import { createResourceApp } from '../src/resource-service/app.js';

const ISS = 'https://auth.local';
const password = randomBytes(12).toString('hex');
const listen = (app, port) => new Promise((r) => { const s = app.listen(port, () => r(s)); });
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');

const auth = await listen(await createAuthApp({
  JWT_ALG: 'ES256', TOKEN_ISSUER: ISS, ALLOWED_AUDIENCES: 'resource-a,resource-b',
  PRIVATE_KEY_PEM: K.privateKey, USERS_FILE: './config/users.json',
  DEMO_PASSWORD: password, MFA_SIMULATION_CODE: randomBytes(3).toString('hex'),
}), 4000);
const mk = (aud) => createResourceApp({
  JWT_ALG: 'ES256', TOKEN_ISSUER: ISS, PUBLIC_KEY_PEM: K.publicKey,
  RESOURCE_AUDIENCE: aud, EXPOSE_REJECTION_REASON: 'true',
});
const A = await listen(await mk('resource-a'), 4001);
const B = await listen(await mk('resource-b'), 4002);

const call = async (name, url, token, esperado) => {
  const r = await fetch(url, { headers: token ? { authorization: `Bearer ${token}` } : {} });
  const body = await r.json().catch(() => ({}));
  const ok = r.status === esperado;
  console.log(`${ok ? 'OK  ' : 'FAIL'} ${String(r.status)}  ${name}${body.reason ? `  [${body.reason}]` : ''}`);
  if (!ok) process.exitCode = 1;
};
const tokenFor = async (audience) => (await (await fetch('http://localhost:4000/login', {
  method: 'POST', headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ username: 'ana', password, audience }),
})).json()).access_token;

const ta = await tokenFor('resource-a');
const [h, p, s] = ta.split('.');
const now = Math.floor(Date.now() / 1000);
const none = `${b64({ alg: 'none', typ: 'JWT' })}.${p}.`;
const tampered = `${h}.${b64({ iss: ISS, aud: 'resource-a', sub: 'admin', iat: now, exp: now + 300 })}.${s}`;
const hs256 = await new SignJWT({}).setProtectedHeader({ alg: 'HS256' }).setIssuer(ISS).setAudience('resource-a')
  .setSubject('ana').setExpirationTime('5m').sign(new TextEncoder().encode('clave-publica-como-secreto'));

console.log('\nResultados (esperado = HTTP indicado):\n');
await call('token de A en resource-a', 'http://localhost:4001/api/me', ta, 200);
await call('token de A en resource-b  (aud distinta)', 'http://localhost:4002/api/me', ta, 401);
await call('header alterado a alg:none', 'http://localhost:4001/api/me', none, 401);
await call('payload alterado (sub=admin)', 'http://localhost:4001/api/me', tampered, 401);
await call('HS256 (confusión de algoritmo)', 'http://localhost:4001/api/me', hs256, 401);
await call('sin token', 'http://localhost:4001/api/me', null, 401);

[auth, A, B].forEach((x) => x.close());
