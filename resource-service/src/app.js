// resource-service: RESOURCE SERVER. Solo conoce la clave pública.
import express from 'express';
import { importSPKI } from 'jose';
import { readFile } from 'node:fs/promises';
import { createJwtMiddleware } from './jwt-middleware.js';

const ALLOWED_ALGS = ['ES256', 'RS256'];

function need(env, name) {
  const v = env[name];
  if (!v) throw new Error(`Falta la variable de entorno ${name} (ver .env.example)`);
  return v;
}

export async function createResourceApp(env = process.env) {
  const alg = env.JWT_ALG || 'ES256';
  if (!ALLOWED_ALGS.includes(alg)) throw new Error(`JWT_ALG debe ser uno de: ${ALLOWED_ALGS.join(', ')}`);

  const audience = need(env, 'RESOURCE_AUDIENCE'); // quién soy yo
  const issuer = need(env, 'TOKEN_ISSUER');        // en quién confío
  const publicKey = await importSPKI(await readFile(need(env, 'PUBLIC_KEY_PATH'), 'utf8'), alg);

  const app = express();
  app.disable('x-powered-by');

  const requireJwt = createJwtMiddleware({
    publicKey, alg, issuer, audience,
    exposeReason: env.EXPOSE_REJECTION_REASON === 'true',
  });

  app.get('/health', (_req, res) => res.json({ status: 'ok', service: audience }));

  app.get('/api/me', requireJwt, (req, res) => {
    const { sub, aud, iss, exp } = req.auth;
    res.json({ service: audience, sub, aud, iss, exp });
  });

  app.get('/api/data', requireJwt, (req, res) => {
    res.json({ service: audience, message: `Datos protegidos de ${audience} para ${req.auth.sub}` });
  });

  return app;
}
