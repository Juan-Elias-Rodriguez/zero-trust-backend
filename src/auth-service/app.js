// auth-service: ISSUER. Único componente que conoce la clave privada de firma.
// Checkpoint 3: el JWT lleva roles[] y attr{} firmados, y /auth/elevate emite privilegios JIT de vida corta.
import express from 'express';
import { SignJWT, jwtVerify, importPKCS8 } from 'jose';
import { readFile } from 'node:fs/promises';
import { createHash, createPublicKey, randomUUID, timingSafeEqual } from 'node:crypto';

export const ALLOWED_ALGS = ['ES256', 'RS256'];
export const MAX_JIT_TTL_SECONDS = 15 * 60; // tope duro de la consigna: 15 minutos
const JIT_ROLES = ['records-admin', 'data-exporter']; // roles que NO se pueden tener de forma permanente

function need(env, name) {
  const v = env[name];
  if (!v) throw new Error(`Falta la variable de entorno ${name} (ver .env.example)`);
  return v;
}

function safeEqual(a, b) {
  const ha = createHash('sha256').update(String(a)).digest();
  const hb = createHash('sha256').update(String(b)).digest();
  return timingSafeEqual(ha, hb);
}

// Evita que una justificación con saltos de línea o caracteres de control falsifique líneas de log.
const clean = (s) => String(s).replace(/[\u0000-\u001f\u007f]/g, ' ').trim();

export async function createAuthApp(env = process.env, deps = {}) {
  const log = deps.log || ((e) => console.log(JSON.stringify({ ts: new Date().toISOString(), svc: 'auth-service', ...e })));
  const alg = env.JWT_ALG || 'ES256';
  if (!ALLOWED_ALGS.includes(alg)) throw new Error(`JWT_ALG debe ser uno de: ${ALLOWED_ALGS.join(', ')}`);

  const issuer = need(env, 'TOKEN_ISSUER');
  const audiences = need(env, 'ALLOWED_AUDIENCES').split(',').map((s) => s.trim()).filter(Boolean);
  const demoPassword = need(env, 'DEMO_PASSWORD');       // viene del entorno, nunca del código
  const mfaCode = need(env, 'MFA_SIMULATION_CODE');      // simula un segundo factor; viene del entorno
  const ttl = Number(env.TOKEN_TTL_SECONDS) || 300;
  const jitTtl = Number(env.JIT_TTL_SECONDS) || MAX_JIT_TTL_SECONDS;
  if (!(jitTtl > 0 && jitTtl <= MAX_JIT_TTL_SECONDS)) {
    throw new Error(`JIT_TTL_SECONDS debe estar entre 1 y ${MAX_JIT_TTL_SECONDS} (15 minutos)`);
  }
  const kid = env.KEY_ID || 'test-key-1';

  const users = JSON.parse(await readFile(need(env, 'USERS_FILE'), 'utf8'));
  for (const [name, u] of Object.entries(users)) {
    // Mínimo privilegio: los roles JIT no pueden ser permanentes ni haber comodines.
    for (const r of [...u.roles, ...u.jit_eligible]) if (r.includes('*')) throw new Error(`Rol con comodín para ${name}: ${r}`);
    for (const r of u.roles) if (JIT_ROLES.includes(r)) throw new Error(`${name} tiene el rol crítico ${r} de forma permanente`);
    for (const r of u.jit_eligible) if (!JIT_ROLES.includes(r)) throw new Error(`${name}: ${r} no es un rol elevable`);
  }

  // La clave PRIVADA llega SOLO por entorno: PRIVATE_KEY_PEM (la inyecta Doppler en memoria) o, en local, PRIVATE_KEY_PATH.
  if (env.PRIVATE_KEY_PEM && env.PRIVATE_KEY_PATH) throw new Error('Definí PRIVATE_KEY_PEM o PRIVATE_KEY_PATH, no ambas');
  const privatePem = env.PRIVATE_KEY_PEM
    ? env.PRIVATE_KEY_PEM.replace(/\\n/g, '\n')
    : await readFile(need(env, 'PRIVATE_KEY_PATH'), 'utf8');
  const privateKey = await importPKCS8(privatePem, alg);
  const publicKey = createPublicKey(privatePem); // el emisor se valida a sí mismo en /auth/elevate

  const sign = (claims, { aud, sub, seconds }) =>
    new SignJWT(claims)
      .setProtectedHeader({ alg, typ: 'JWT', kid })
      .setIssuer(issuer).setAudience(aud).setSubject(sub)
      .setJti(randomUUID()).setIssuedAt().setExpirationTime(`${seconds}s`)
      .sign(privateKey);

  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '2kb' }));

  app.get('/health', (_req, res) => res.json({ status: 'ok', service: 'auth-service', alg }));

  // POST /login { username, password, audience, mfa_code? }
  app.post('/login', async (req, res) => {
    const { username, password, audience, mfa_code: code } = req.body ?? {};
    if (typeof username !== 'string' || typeof password !== 'string' || typeof audience !== 'string') {
      return res.status(400).json({ error: 'bad_request' });
    }
    const user = Object.hasOwn(users, username) ? users[username] : undefined;
    const okPass = safeEqual(password, demoPassword);
    if (!user || !okPass) {
      log({ event: 'login', result: 'DENY', sub: clean(username).slice(0, 40) });
      return res.status(401).json({ error: 'invalid_credentials' });
    }
    if (!audiences.includes(audience)) return res.status(400).json({ error: 'unknown_audience' });

    const mfa = typeof code === 'string' && safeEqual(code, mfaCode);
    const token = await sign(
      { roles: user.roles, attr: { dept: user.dept, mfa, jit: false } }, // roles y atributos viajan FIRMADOS
      { aud: audience, sub: username, seconds: ttl },
    );
    log({ event: 'login', result: 'ALLOW', sub: username, roles: user.roles, mfa });
    res.json({ access_token: token, token_type: 'Bearer', expires_in: ttl });
  });

  // POST /auth/elevate { role, justification, mfa_code }  + Authorization: Bearer <token base>
  app.post('/auth/elevate', async (req, res) => {
    const deny = (status, reason, sub) => {
      log({ event: 'elevate', result: 'DENY', reason, sub });
      return res.status(status).json({ error: status === 401 ? 'unauthorized' : 'forbidden', reason });
    };

    // 1) El usuario debe presentar un token base válido, emitido por este mismo servicio.
    const [scheme, presented] = (req.headers.authorization || '').split(' ');
    if (scheme !== 'Bearer' || !presented) return deny(401, 'MISSING_TOKEN');
    let base;
    try {
      ({ payload: base } = await jwtVerify(presented, publicKey, {
        algorithms: [alg], issuer, requiredClaims: ['exp', 'sub', 'aud'], clockTolerance: 5,
      }));
    } catch {
      return deny(401, 'INVALID_TOKEN');
    }
    const sub = base.sub;
    const aud = Array.isArray(base.aud) ? base.aud[0] : base.aud;
    if (!audiences.includes(aud)) return deny(401, 'INVALID_TOKEN', sub);

    // 2) No se eleva desde un token ya elevado (evita renovar privilegios en cadena).
    if (base.attr?.jit === true) return deny(403, 'ALREADY_ELEVATED', sub);

    // 3) Elegibilidad: se decide con los datos del servidor, no con lo que diga el cliente.
    const user = Object.hasOwn(users, sub) ? users[sub] : undefined;
    const { role, justification, mfa_code: code } = req.body ?? {};
    if (typeof role !== 'string' || typeof justification !== 'string') return deny(400, 'BAD_REQUEST', sub);
    if (!user || !user.jit_eligible.includes(role)) return deny(403, 'NOT_ELIGIBLE', sub);

    // 4) Justificación de negocio y segundo factor (simulado) frescos en esta misma petición.
    const why = clean(justification);
    if (why.length < 15 || why.length > 200) return deny(400, 'JUSTIFICATION_REQUIRED', sub);
    if (typeof code !== 'string' || !safeEqual(code, mfaCode)) return deny(403, 'MFA_FAILED', sub);

    // 5) Token nuevo, corto, con el rol elevado agregado y atributos de auditoría.
    const token = await sign(
      {
        roles: [...user.roles, role],
        attr: { dept: user.dept, mfa: true, jit: true, elevated_role: role, justification: why },
      },
      { aud, sub, seconds: jitTtl },
    );
    log({ event: 'elevate', result: 'ALLOW', sub, role, ttl: jitTtl, justification: why });
    res.json({ access_token: token, token_type: 'Bearer', expires_in: jitTtl, elevated_role: role });
  });

  return app;
}
