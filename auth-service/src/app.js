// auth-service: ISSUER. Es el único componente que conoce la clave privada de firma.
import express from 'express';
import { SignJWT, importPKCS8 } from 'jose';
import { readFile } from 'node:fs/promises';
import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';

// Whitelist de algoritmos que este proyecto acepta. Nunca "none" ni HS*.
export const ALLOWED_ALGS = ['ES256', 'RS256'];

function need(env, name) {
  const v = env[name];
  if (!v) throw new Error(`Falta la variable de entorno ${name} (ver .env.example)`);
  return v;
}

// Comparación en tiempo constante (se comparan hashes de igual largo).
function safeEqual(a, b) {
  const ha = createHash('sha256').update(String(a)).digest();
  const hb = createHash('sha256').update(String(b)).digest();
  return timingSafeEqual(ha, hb);
}

export async function createAuthApp(env = process.env) {
  const alg = env.JWT_ALG || 'ES256';
  if (!ALLOWED_ALGS.includes(alg)) throw new Error(`JWT_ALG debe ser uno de: ${ALLOWED_ALGS.join(', ')}`);

  const issuer = need(env, 'TOKEN_ISSUER');
  const audiences = need(env, 'ALLOWED_AUDIENCES').split(',').map((s) => s.trim()).filter(Boolean);
  const demoUser = need(env, 'DEMO_USER');
  const demoPassword = need(env, 'DEMO_PASSWORD'); // nunca en el código: viene del entorno
  const ttl = Number(env.TOKEN_TTL_SECONDS) || 300;
  const kid = env.KEY_ID || 'test-key-1';

  // La RUTA de la clave viene del entorno; la clave se lee del archivo, no del código.
  // jose rechaza RSA < 2048 bits y curvas distintas de P-256 para ES256.
  const privateKey = await importPKCS8(await readFile(need(env, 'PRIVATE_KEY_PATH'), 'utf8'), alg);

  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '2kb' }));

  app.get('/health', (_req, res) => res.json({ status: 'ok', service: 'auth-service', alg }));

  // POST /login { username, password, audience }
  app.post('/login', async (req, res) => {
    const { username, password, audience } = req.body ?? {};
    if (typeof username !== 'string' || typeof password !== 'string' || typeof audience !== 'string') {
      return res.status(400).json({ error: 'bad_request' });
    }
    // Se evalúan ambas comparaciones siempre, para no filtrar cuál falló.
    const okUser = safeEqual(username, demoUser);
    const okPass = safeEqual(password, demoPassword);
    if (!(okUser && okPass)) return res.status(401).json({ error: 'invalid_credentials' });

    if (!audiences.includes(audience)) {
      return res.status(400).json({ error: 'unknown_audience' });
    }

    const token = await new SignJWT({})
      .setProtectedHeader({ alg, typ: 'JWT', kid })
      .setIssuer(issuer)          // iss: quién emite
      .setAudience(audience)      // aud: para qué servicio es (evita Token Confusion)
      .setSubject(username)
      .setJti(randomUUID())
      .setIssuedAt()
      .setExpirationTime(`${ttl}s`) // exp: vida corta
      .sign(privateKey);

    res.json({ access_token: token, token_type: 'Bearer', expires_in: ttl });
  });

  return app;
}
