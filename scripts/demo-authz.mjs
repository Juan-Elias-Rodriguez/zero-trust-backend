// Demo del Checkpoint 3: muestra decisiones RBAC/ABAC y la elevación JIT con los logs reales de ambos servicios.
// No necesita .env: contraseña y MFA son aleatorios por corrida. Las claves se generan en memoria (no hay PEM en el repo).
import { randomBytes } from 'node:crypto';
import { generateKeyPairSync } from 'node:crypto';
// Claves EFÍMERAS en memoria: nunca se escriben a disco ni se versionan (el repo no contiene ningún PEM).
const K = generateKeyPairSync('ec', { namedCurve: 'P-256', publicKeyEncoding: { type: 'spki', format: 'pem' }, privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
import { createAuthApp } from '../src/auth-service/app.js';
import { createResourceApp } from '../src/resource-service/app.js';

const password = randomBytes(8).toString('hex');
const mfa = randomBytes(3).toString('hex');
const ISS = 'https://auth.local';

// hace que "ahora" caiga a las hh:00 hora local (así la demo no depende de la hora en que la corras)
function offsetFor(h) {
  const d = new Date(); let off = h * 60 - (d.getUTCHours() * 60 + d.getUTCMinutes());
  while (off > 720) off -= 1440; while (off < -720) off += 1440; return String(off);
}
const listen = (app, port) => new Promise((r) => { const s = app.listen(port, () => r(s)); });
const authS = await listen(await createAuthApp({
  JWT_ALG: 'ES256', TOKEN_ISSUER: ISS, ALLOWED_AUDIENCES: 'resource-a', PRIVATE_KEY_PEM: K.privateKey,
  USERS_FILE: './config/users.json', DEMO_PASSWORD: password, MFA_SIMULATION_CODE: mfa, JIT_TTL_SECONDS: '900',
}), 4000);
const mk = (tz, cidrs = '127.0.0.0/8,::1/128') => createResourceApp({
  JWT_ALG: 'ES256', TOKEN_ISSUER: ISS, PUBLIC_KEY_PEM: K.publicKey, RESOURCE_AUDIENCE: 'resource-a',
  EXPOSE_REJECTION_REASON: 'true', ACCESS_WINDOW: '09:00-18:00', ACCESS_WINDOW_TZ_OFFSET_MINUTES: tz,
  ALLOWED_CIDRS: cidrs,
});
const inS = await listen(await mk(offsetFor(12)), 4001);   // simula las 12:00 locales
const outS = await listen(await mk(offsetFor(3)), 4002);   // simula las 03:00 locales
const netS = await listen(await mk(offsetFor(12), '203.0.113.0/24'), 4003);   // 12:00 pero solo acepta la red 203.0.113.0/24 (el cliente es 127.0.0.1)

const J = { 'content-type': 'application/json' };
const call = async (label, method, url, { token, body } = {}) => {
  console.log(`\n### ${label}`);
  const r = await fetch(url, { method, headers: { ...J, ...(token ? { authorization: `Bearer ${token}` } : {}) }, body: body && JSON.stringify(body) });
  console.log(`--> HTTP ${r.status}`);
  return r;
};
const login = async (u, withMfa) => (await (await fetch('http://localhost:4000/login', { method: 'POST', headers: J,
  body: JSON.stringify({ username: u, password, audience: 'resource-a', ...(withMfa ? { mfa_code: mfa } : {}) }) })).json()).access_token;

const luis = await login('luis', true);
const anaBase = await login('ana', false);
const anaMfa = await login('ana', true);

await call('1. luis (reader) lee registros de su departamento: PERMITIDO', 'GET', 'http://localhost:4001/api/records', { token: luis });
await call('2. luis (reader) intenta crear: RECHAZADO por RBAC (rol)', 'POST', 'http://localhost:4001/api/records', { token: luis, body: { title: 'x' } });
await call('3. ana sin MFA intenta crear: RECHAZADO por ABAC (attr.mfa=false)', 'POST', 'http://localhost:4001/api/records', { token: anaBase, body: { title: 'x' } });
await call('4. ana con MFA crea un registro: PERMITIDO', 'POST', 'http://localhost:4001/api/records', { token: anaMfa, body: { title: 'Caso de prueba nuevo' } });
await call('5. ana intenta borrar sin elevación: RECHAZADO (no tiene rol records-admin)', 'DELETE', 'http://localhost:4001/api/records/r1', { token: anaMfa });
console.log('\n### 6. ana solicita elevación JIT con justificación y MFA');
const el = await fetch('http://localhost:4000/auth/elevate', { method: 'POST', headers: { ...J, authorization: `Bearer ${anaBase}` },
  body: JSON.stringify({ role: 'data-exporter', justification: 'Exportación para auditoría trimestral, ticket QA-204', mfa_code: mfa }) });
const elj = await el.json(); console.log(`--> HTTP ${el.status} (expires_in=${elj.expires_in}s, rol elevado=${elj.elevated_role})`);
await call('7. ana exporta con token JIT DENTRO de la ventana horaria: PERMITIDO', 'GET', 'http://localhost:4001/api/exports/records', { token: elj.access_token });
await call('8. ana exporta con el MISMO token FUERA de la ventana horaria: RECHAZADO por ABAC', 'GET', 'http://localhost:4002/api/exports/records', { token: elj.access_token });
await call('9. luis pide elevación sin ser elegible', 'POST', 'http://localhost:4000/auth/elevate', {
  token: luis, body: { role: 'records-admin', justification: 'Quiero borrar registros viejos', mfa_code: mfa } });
await call('10. ana exporta con token JIT válido y dentro del horario, pero desde una IP NO permitida: RECHAZADO por ABAC (red)', 'GET', 'http://localhost:4003/api/exports/records', { token: elj.access_token });
[authS, inS, outS, netS].forEach((s) => s.close());
