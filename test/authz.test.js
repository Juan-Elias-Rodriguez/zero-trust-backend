// Pruebas del Checkpoint 3: RBAC + ABAC + elevación JIT. Claves, contraseña y MFA se generan por corrida.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createAuthApp, MAX_JIT_TTL_SECONDS } from '../src/auth-service/app.js';
import { createResourceApp } from '../src/resource-service/app.js';
import { validatePolicy, POLICY, ROLES } from '../src/resource-service/policy.js';

const USERS = join(dirname(fileURLToPath(import.meta.url)), '..', 'config', 'users.json');
const ISS = 'https://auth.test';
const pem = { publicKeyEncoding: { type: 'spki', format: 'pem' }, privateKeyEncoding: { type: 'pkcs8', format: 'pem' } };
const decode = (t) => JSON.parse(Buffer.from(t.split('.')[1], 'base64url'));

let dir, servers = [], auth, inWindow, outWindow, other, password, mfa, advanceMs = 0;
const authLog = [], audit = [];

const listen = (app) => new Promise((r) => { const s = app.listen(0, () => { servers.push(s); r(`http://127.0.0.1:${s.address().port}`); }); });
const send = (method, url, { token, body, headers } = {}) => fetch(url, {
  method, body: body ? JSON.stringify(body) : undefined,
  headers: { ...(body ? { 'content-type': 'application/json' } : {}), ...(token ? { authorization: `Bearer ${token}` } : {}), ...headers },
});
const reason = async (r) => (await r.json()).reason;

async function login(username, { withMfa = false, audience = 'resource-a' } = {}) {
  const r = await send('POST', `${auth}/login`, { body: { username, password, audience, ...(withMfa ? { mfa_code: mfa } : {}) } });
  assert.equal(r.status, 200);
  return (await r.json()).access_token;
}
async function elevate(token, role, over = {}) {
  return send('POST', `${auth}/auth/elevate`, {
    token, body: { role, justification: 'Borrado autorizado por ticket QA-123', mfa_code: mfa, ...over },
  });
}
async function jit(user, role) {
  const base = await login(user);
  const r = await elevate(base, role);
  assert.equal(r.status, 200);
  return (await r.json()).access_token;
}
// offset de zona horaria que hace que "ahora" caiga a las hh:00 hora local
function offsetFor(hourLocal) {
  const d = new Date();
  const utcMin = d.getUTCHours() * 60 + d.getUTCMinutes();
  let off = hourLocal * 60 - utcMin;
  while (off > 720) off -= 1440;
  while (off < -720) off += 1440;
  return String(off);
}

before(async () => {
  dir = mkdtempSync(join(tmpdir(), 'zt3-'));
  const k = generateKeyPairSync('ec', { namedCurve: 'P-256', ...pem });
  writeFileSync(join(dir, 'priv.pem'), k.privateKey);
  writeFileSync(join(dir, 'pub.pem'), k.publicKey);
  password = randomBytes(10).toString('hex');
  mfa = randomBytes(4).toString('hex');

  auth = await listen(await createAuthApp({
    JWT_ALG: 'ES256', TOKEN_ISSUER: ISS, PRIVATE_KEY_PATH: join(dir, 'priv.pem'),
    ALLOWED_AUDIENCES: 'resource-a,resource-b', USERS_FILE: USERS, DEMO_PASSWORD: password, MFA_SIMULATION_CODE: mfa,
    JIT_TTL_SECONDS: '900',
  }, { log: (e) => authLog.push(e) }));

  const base = (aud, tz) => ({
    JWT_ALG: 'ES256', TOKEN_ISSUER: ISS, PUBLIC_KEY_PATH: join(dir, 'pub.pem'), RESOURCE_AUDIENCE: aud,
    EXPOSE_REJECTION_REASON: 'true', ACCESS_WINDOW: '09:00-18:00', ACCESS_WINDOW_TZ_OFFSET_MINUTES: tz,
    ALLOWED_CIDRS: '127.0.0.0/8,::1/128',
  });
  const deps = () => ({ audit: (e) => audit.push(e), now: () => new Date(Date.now() + advanceMs) });
  inWindow = await listen(await createResourceApp(base('resource-a', offsetFor(12)), deps()));   // "ahora" = 12:00 local
  outWindow = await listen(await createResourceApp(base('resource-a', offsetFor(3)), deps()));   // "ahora" = 03:00 local
  other = await listen(await createResourceApp(base('resource-b', offsetFor(12)), deps()));
});
after(() => { servers.forEach((s) => s.close()); rmSync(dir, { recursive: true, force: true }); });

test('el JWT trae roles[] y attr{} firmados; el login sin MFA deja attr.mfa=false', async () => {
  const p = decode(await login('luis'));
  assert.deepEqual(p.roles, ['reader']);
  assert.deepEqual(p.attr, { dept: 'qa', mfa: false, jit: false });
  assert.equal(decode(await login('ana', { withMfa: true })).attr.mfa, true);
});

test('RBAC: reader lee, pero ve solo registros de su departamento (ABAC)', async () => {
  const r = await send('GET', `${inWindow}/api/records`, { token: await login('luis') });
  assert.equal(r.status, 200);
  assert.deepEqual((await r.json()).map((x) => x.id).sort(), ['r1', 'r2']);
});

test('RBAC: reader no puede crear ni editar (403 ROLE_NOT_ALLOWED)', async () => {
  const token = await login('luis', { withMfa: true });
  const post = await send('POST', `${inWindow}/api/records`, { token, body: { title: 'x' } });
  assert.equal(post.status, 403); assert.equal(await reason(post), 'ROLE_NOT_ALLOWED');
  const put = await send('PUT', `${inWindow}/api/records/r2`, { token, body: { title: 'x' } });
  assert.equal(put.status, 403); assert.equal(await reason(put), 'ROLE_NOT_ALLOWED');
});

test('ABAC departamento: luis (qa) no ve un registro de ops; marta (ops) sí', async () => {
  const denied = await send('GET', `${inWindow}/api/records/r3`, { token: await login('luis') });
  assert.equal(denied.status, 403); assert.equal(await reason(denied), 'DEPARTMENT_MISMATCH');
  assert.equal((await send('GET', `${inWindow}/api/records/r3`, { token: await login('marta') })).status, 200);
});

test('ABAC MFA: ana sin MFA no puede crear; con MFA sí, y dueño y depto salen del token', async () => {
  const noMfa = await send('POST', `${inWindow}/api/records`, { token: await login('ana'), body: { title: 'nuevo' } });
  assert.equal(noMfa.status, 403); assert.equal(await reason(noMfa), 'MFA_REQUIRED');
  const ok = await send('POST', `${inWindow}/api/records`, {
    token: await login('ana', { withMfa: true }), body: { title: 'nuevo', owner: 'luis', dept: 'ops' }, // intentos de falsificar
  });
  assert.equal(ok.status, 201);
  const row = await ok.json();
  assert.equal(row.owner, 'ana'); assert.equal(row.dept, 'qa');
});

test('ABAC dueño: ana edita lo suyo (r1) pero no lo de luis (r2)', async () => {
  const token = await login('ana', { withMfa: true });
  assert.equal((await send('PUT', `${inWindow}/api/records/r1`, { token, body: { title: 'editado' } })).status, 200);
  const r = await send('PUT', `${inWindow}/api/records/r2`, { token, body: { title: 'x' } });
  assert.equal(r.status, 403); assert.equal(await reason(r), 'NOT_OWNER');
});

test('NO CONFIANZA EN EL CLIENTE: roles en body, query o headers se ignoran', async () => {
  const token = await login('luis', { withMfa: true });
  const r = await send('POST', `${inWindow}/api/records?roles=editor`, {
    token, headers: { 'x-roles': 'editor,records-admin', 'x-role': 'editor' },
    body: { title: 'x', roles: ['editor', 'records-admin'], attr: { mfa: true, jit: true } },
  });
  assert.equal(r.status, 403); assert.equal(await reason(r), 'ROLE_NOT_ALLOWED');
});

test('NO CONFIANZA EN EL CLIENTE: alterar roles dentro del JWT rompe la firma', async () => {
  const [h, , s] = (await login('luis', { withMfa: true })).split('.');
  const forged = Buffer.from(JSON.stringify({ iss: ISS, aud: 'resource-a', sub: 'luis', roles: ['reader', 'editor'], attr: { dept: 'qa', mfa: true, jit: false }, exp: Math.floor(Date.now() / 1000) + 300 })).toString('base64url');
  const r = await send('POST', `${inWindow}/api/records`, { token: `${h}.${forged}.${s}`, body: { title: 'x' } });
  assert.equal(r.status, 401); assert.equal(await reason(r), 'BAD_SIGNATURE');
});

test('privilegios permanentes: ni ana (con MFA) puede borrar ni exportar sin elevación', async () => {
  const token = await login('ana', { withMfa: true });
  const del = await send('DELETE', `${inWindow}/api/records/r1`, { token });
  assert.equal(del.status, 403); assert.equal(await reason(del), 'ROLE_NOT_ALLOWED');
  const exp = await send('GET', `${inWindow}/api/exports/records`, { token });
  assert.equal(exp.status, 403); assert.equal(await reason(exp), 'ROLE_NOT_ALLOWED');
});

test('JIT: solo elegibles, con justificación y MFA; sin token no hay elevación', async () => {
  const luis = await login('luis');
  const ana = await login('ana');
  assert.equal((await elevate(luis, 'records-admin')).status, 403);                                  // NOT_ELIGIBLE
  assert.equal((await elevate(ana, 'records-admin', { justification: 'corto' })).status, 400);        // sin justificación real
  const badMfa = await elevate(ana, 'records-admin', { mfa_code: 'incorrecto' });
  assert.equal(badMfa.status, 403); assert.equal(await reason(badMfa), 'MFA_FAILED');
  assert.equal((await elevate(ana, 'admin')).status, 403);                                           // rol inexistente
  assert.equal((await send('POST', `${auth}/auth/elevate`, { body: { role: 'records-admin' } })).status, 401);
  assert.equal((await elevate('x.y.z', 'records-admin')).status, 401);
});

test('JIT: el token elevado vive como máximo 15 minutos y marca jit, rol y justificación', async () => {
  const p = decode(await jit('ana', 'records-admin'));
  assert.ok(p.exp - p.iat <= MAX_JIT_TTL_SECONDS && p.exp - p.iat === 900);
  assert.ok(p.roles.includes('records-admin') && p.roles.includes('editor'));
  assert.equal(p.attr.jit, true); assert.equal(p.attr.mfa, true);
  assert.equal(p.attr.elevated_role, 'records-admin');
  assert.match(p.attr.justification, /QA-123/);
});

test('JIT: con el token elevado ana borra un registro del depto; sin él no podía', async () => {
  const created = await (await send('POST', `${inWindow}/api/records`, { token: await login('ana', { withMfa: true }), body: { title: 'para borrar' } })).json();
  const del = await send('DELETE', `${inWindow}/api/records/${created.id}`, { token: await jit('ana', 'records-admin') });
  assert.equal(del.status, 204);
  assert.equal((await send('GET', `${inWindow}/api/records/${created.id}`, { token: await login('ana') })).status, 404);
});

test('JIT: no se puede elevar desde un token ya elevado', async () => {
  const elevated = await jit('ana', 'records-admin');
  const r = await elevate(elevated, 'data-exporter');
  assert.equal(r.status, 403); assert.equal(await reason(r), 'ALREADY_ELEVATED');
});

test('EXPIRACIÓN FORZADA: a los 14 min el token JIT sirve; a los 16 min ya no', async () => {
  const token = await jit('ana', 'records-admin');
  advanceMs = 14 * 60 * 1000;
  assert.notEqual((await send('DELETE', `${inWindow}/api/records/no-existe`, { token })).status, 401);
  advanceMs = 16 * 60 * 1000;
  const r = await send('DELETE', `${inWindow}/api/records/no-existe`, { token });
  advanceMs = 0;
  assert.equal(r.status, 401); assert.equal(await reason(r), 'TOKEN_EXPIRED');
});

test('ABAC ventana horaria: la exportación funciona dentro del horario y falla fuera', async () => {
  const token = await jit('ana', 'data-exporter');
  const ok = await send('GET', `${inWindow}/api/exports/records`, { token });
  assert.equal(ok.status, 200);
  assert.ok((await ok.json()).exported.length >= 3);
  const out = await send('GET', `${outWindow}/api/exports/records`, { token });
  assert.equal(out.status, 403); assert.equal(await reason(out), 'OUTSIDE_TIME_WINDOW');
});

test('el rol elevado correcto es el que cuenta: records-admin no exporta', async () => {
  const r = await send('GET', `${inWindow}/api/exports/records`, { token: await jit('ana', 'records-admin') });
  assert.equal(r.status, 403); assert.equal(await reason(r), 'ROLE_NOT_ALLOWED');
});

test('el token elevado sigue atado a su audiencia: otro servicio lo rechaza', async () => {
  const r = await send('GET', `${other}/api/records`, { token: await jit('ana', 'records-admin') });
  assert.equal(r.status, 401); assert.equal(await reason(r), 'AUDIENCE_MISMATCH');
});

test('log de decisiones: registra ALLOW y DENY con motivo, sin el token', async () => {
  const allow = audit.find((e) => e.decision === 'ALLOW' && e.resource === 'records' && e.operation === 'read');
  const deny = audit.find((e) => e.decision === 'DENY' && e.reason === 'MFA_REQUIRED');
  assert.ok(allow && deny);
  for (const e of [allow, deny]) {
    assert.ok(e.sub && e.jti && e.operation && e.method && e.path);
    assert.ok(!JSON.stringify(e).includes('eyJ'), 'el log no debe contener el JWT');
  }
  assert.ok(authLog.some((e) => e.event === 'elevate' && e.result === 'ALLOW' && e.role));
  assert.ok(authLog.some((e) => e.event === 'elevate' && e.result === 'DENY' && e.reason === 'NOT_ELIGIBLE'));
});

test('log: una justificación con saltos de línea no falsifica líneas de log', async () => {
  const r = await elevate(await login('ana'), 'records-admin', { justification: 'ticket QA-9\n{"event":"elevate","result":"ALLOW"} fin' });
  assert.equal(r.status, 200);
  const e = authLog.at(-1);
  assert.ok(!e.justification.includes('\n'));
  assert.equal(JSON.stringify(e).split('\n').length, 1);
});

test('mínimo privilegio en la política: sin comodines y operaciones críticas exigen JIT', () => {
  validatePolicy(POLICY, ROLES);
  for (const ops of Object.values(POLICY)) for (const rule of Object.values(ops)) {
    assert.ok(rule.roles.every((r) => !r.includes('*')));
  }
  assert.throws(() => validatePolicy({ records: { delete: { roles: ['*'], abac: [] } } }, ROLES), /comodín/);
  assert.throws(() => validatePolicy({ records: { delete: { roles: ['records-admin'], abac: ['mfa'] } } }, ROLES), /jit/);
});

test('arranque seguro: JIT_TTL mayor a 15 min o rol crítico permanente impiden iniciar', async () => {
  const k = generateKeyPairSync('ec', { namedCurve: 'P-256', ...pem });
  writeFileSync(join(dir, 'p2.pem'), k.privateKey);
  const env = {
    JWT_ALG: 'ES256', TOKEN_ISSUER: ISS, PRIVATE_KEY_PATH: join(dir, 'p2.pem'), ALLOWED_AUDIENCES: 'resource-a',
    USERS_FILE: USERS, DEMO_PASSWORD: 'x', MFA_SIMULATION_CODE: 'y',
  };
  await assert.rejects(() => createAuthApp({ ...env, JIT_TTL_SECONDS: '901' }, { log() {} }), /JIT_TTL_SECONDS/);
  writeFileSync(join(dir, 'bad.json'), JSON.stringify({ eve: { roles: ['reader', 'records-admin'], dept: 'qa', jit_eligible: [] } }));
  await assert.rejects(() => createAuthApp({ ...env, USERS_FILE: join(dir, 'bad.json') }, { log() {} }), /de forma permanente/);
  writeFileSync(join(dir, 'wild.json'), JSON.stringify({ eve: { roles: ['*'], dept: 'qa', jit_eligible: [] } }));
  await assert.rejects(() => createAuthApp({ ...env, USERS_FILE: join(dir, 'wild.json') }, { log() {} }), /comodín/);
});


// ---------------------------------------------------------------- Contexto de RED (IP) - entrega final
test('ABAC red: con ALLOWED_CIDRS que NO incluye al cliente, una operación crítica con token JIT válido se rechaza (NETWORK_NOT_ALLOWED)', async () => {
  const restricted = await listen(await createResourceApp({
    JWT_ALG: 'ES256', TOKEN_ISSUER: ISS, PUBLIC_KEY_PATH: join(dir, 'pub.pem'), RESOURCE_AUDIENCE: 'resource-a',
    EXPOSE_REJECTION_REASON: 'true', ACCESS_WINDOW: '00:00-23:59', ACCESS_WINDOW_TZ_OFFSET_MINUTES: '0',
    ALLOWED_CIDRS: '203.0.113.0/24',   // red de documentación (TEST-NET-3): el cliente de la prueba (127.0.0.1) no pertenece
  }, { audit: (e) => audit.push(e) }));
  const token = await jit('ana', 'data-exporter');
  const r = await send('GET', `${restricted}/api/exports/records`, { token });
  assert.equal(r.status, 403); assert.equal(await reason(r), 'NETWORK_NOT_ALLOWED');
});

test('ABAC red: X-Forwarded-For NO se confía por defecto (un atacante no puede fingir una IP permitida)', async () => {
  const only = await listen(await createResourceApp({
    JWT_ALG: 'ES256', TOKEN_ISSUER: ISS, PUBLIC_KEY_PATH: join(dir, 'pub.pem'), RESOURCE_AUDIENCE: 'resource-a',
    EXPOSE_REJECTION_REASON: 'true', ACCESS_WINDOW: '00:00-23:59', ACCESS_WINDOW_TZ_OFFSET_MINUTES: '0', ALLOWED_CIDRS: '203.0.113.0/24',
  }));
  const token = await jit('ana', 'data-exporter');
  const r = await send('GET', `${only}/api/exports/records`, { token, headers: { 'x-forwarded-for': '203.0.113.9', 'x-real-ip': '203.0.113.9' } });
  assert.equal(r.status, 403); assert.equal(await reason(r), 'NETWORK_NOT_ALLOWED');
});

test('ABAC red: sin ALLOWED_CIDRS se deniega (fail-closed) y un CIDR inválido impide el arranque', async () => {
  const noCidr = await listen(await createResourceApp({
    JWT_ALG: 'ES256', TOKEN_ISSUER: ISS, PUBLIC_KEY_PATH: join(dir, 'pub.pem'), RESOURCE_AUDIENCE: 'resource-a',
    EXPOSE_REJECTION_REASON: 'true', ACCESS_WINDOW: '00:00-23:59', ACCESS_WINDOW_TZ_OFFSET_MINUTES: '0',
  }));
  const token = await jit('ana', 'data-exporter');
  const r = await send('GET', `${noCidr}/api/exports/records`, { token });
  assert.equal(r.status, 403); assert.equal(await reason(r), 'NETWORK_NOT_ALLOWED');
  for (const bad of ['10.0.0.0/33', 'no-es-ip/8', '10.0.0.0', '::1/129'])
    await assert.rejects(createResourceApp({ JWT_ALG: 'ES256', TOKEN_ISSUER: ISS, PUBLIC_KEY_PATH: join(dir, 'pub.pem'), RESOURCE_AUDIENCE: 'x', ALLOWED_CIDRS: bad }), /CIDR inválido/);
});

test('ABAC red: parseCidrs/normalizeIp (IPv4, IPv6 e IPv4 mapeada en IPv6)', async () => {
  const { parseCidrs, normalizeIp, PREDICATES } = await import('../src/resource-service/abac.js');
  const cfg = { allowedNetworks: parseCidrs('10.0.0.0/8, 192.168.1.0/24, fd00::/8') };
  const t = (ip) => PREDICATES.trustedNetwork({ ip: normalizeIp(ip), cfg });
  assert.equal(t('10.1.2.3'), null); assert.equal(t('::ffff:10.1.2.3'), null); assert.equal(t('192.168.1.77'), null); assert.equal(t('fd12::1'), null);
  assert.equal(t('192.168.2.1'), 'NETWORK_NOT_ALLOWED'); assert.equal(t('8.8.8.8'), 'NETWORK_NOT_ALLOWED'); assert.equal(t(undefined), 'NETWORK_NOT_ALLOWED'); assert.equal(t('basura'), 'NETWORK_NOT_ALLOWED');
});
