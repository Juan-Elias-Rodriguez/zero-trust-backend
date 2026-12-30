// resource-service: RESOURCE SERVER. Solo conoce la clave pública.
// Checkpoint 3: autenticación (JWT asimétrico) + autorización híbrida RBAC/ABAC con log de decisiones.
import express from 'express';
import { importSPKI } from 'jose';
import { readFile } from 'node:fs/promises';
import { createJwtMiddleware } from './jwt-middleware.js';
import { createAuthorize } from './authorize.js';
import { POLICY, validatePolicy } from './policy.js';
import { parseWindow } from './abac.js';
import { createStore } from './store.js';

const ALLOWED_ALGS = ['ES256', 'RS256'];

function need(env, name) {
  const v = env[name];
  if (!v) throw new Error(`Falta la variable de entorno ${name} (ver .env.example)`);
  return v;
}

export async function createResourceApp(env = process.env, deps = {}) {
  const alg = env.JWT_ALG || 'ES256';
  if (!ALLOWED_ALGS.includes(alg)) throw new Error(`JWT_ALG debe ser uno de: ${ALLOWED_ALGS.join(', ')}`);
  validatePolicy(POLICY); // una política insegura impide el arranque

  const audience = need(env, 'RESOURCE_AUDIENCE');
  const issuer = need(env, 'TOKEN_ISSUER');
  const publicKey = await importSPKI(await readFile(need(env, 'PUBLIC_KEY_PATH'), 'utf8'), alg);
  const now = deps.now || (() => new Date());
  const store = deps.store || createStore();
  const exposeReason = env.EXPOSE_REJECTION_REASON === 'true';
  const audit = deps.audit || ((e) => console.log(JSON.stringify({ ts: now().toISOString(), svc: audience, ...e })));
  const cfg = {
    ...parseWindow(env.ACCESS_WINDOW || '09:00-18:00'),
    tzOffsetMinutes: Number(env.ACCESS_WINDOW_TZ_OFFSET_MINUTES ?? -180),
    exposeReason,
  };

  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '4kb' }));

  const requireJwt = createJwtMiddleware({ publicKey, alg, issuer, audience, exposeReason, now });
  const authorize = createAuthorize({ policy: POLICY, cfg, now, audit });

  app.get('/health', (_req, res) => res.json({ status: 'ok', service: audience }));

  // Checkpoint 2 (solo autenticación)
  app.get('/api/me', requireJwt, (req, res) => {
    const { sub, aud, iss, exp, roles, attr } = req.auth;
    res.json({ service: audience, sub, aud, iss, exp, roles, attr });
  });
  app.get('/api/data', requireJwt, (req, res) => {
    res.json({ service: audience, message: `Datos protegidos de ${audience} para ${req.auth.sub}` });
  });

  // Checkpoint 3 (autenticación + autorización). Nota: NINGUNA ruta lee roles de body, query ni headers.
  app.get('/api/records', requireJwt, authorize('records', 'read'), (req, res) => {
    res.json(store.list(req.auth.attr.dept));
  });
  app.get('/api/records/:id', requireJwt, authorize('records', 'read', { load: (r) => store.get(r.params.id) }),
    (req, res) => res.json(req.resource));
  app.post('/api/records', requireJwt, authorize('records', 'create'), (req, res) => {
    const title = typeof req.body?.title === 'string' ? req.body.title.slice(0, 120) : '';
    if (!title) return res.status(400).json({ error: 'bad_request' });
    // dueño y departamento salen del TOKEN, no del body
    res.status(201).json(store.create({ title, owner: req.auth.sub, dept: req.auth.attr.dept }));
  });
  app.put('/api/records/:id', requireJwt, authorize('records', 'update', { load: (r) => store.get(r.params.id) }),
    (req, res) => {
      const title = typeof req.body?.title === 'string' ? req.body.title.slice(0, 120) : '';
      if (!title) return res.status(400).json({ error: 'bad_request' });
      res.json(store.update(req.resource.id, { title }));
    });
  app.delete('/api/records/:id', requireJwt, authorize('records', 'delete', { load: (r) => store.get(r.params.id) }),
    (req, res) => { store.remove(req.resource.id); res.status(204).end(); });
  app.get('/api/exports/records', requireJwt, authorize('exports', 'read'), (_req, res) => {
    res.json({ exported: store.all() });
  });

  return app;
}
