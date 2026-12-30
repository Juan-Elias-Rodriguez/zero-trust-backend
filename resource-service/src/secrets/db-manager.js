// Administra el pool de PostgreSQL con credenciales EFÍMERAS:
//  - arranque: pide credenciales al SecretsProvider y verifica la conexión; si falla, NO arranca (fail-closed)
//  - rotación proactiva: antes de que venza el lease (a RENEW_AT_FRACTION del TTL) pide un par nuevo, arma un pool
//    nuevo, lo intercambia y recién ahí cierra el pool viejo y revoca su lease  -> sin cortes
//  - recuperación reactiva: si una consulta falla por credencial revocada/vencida, re-solicita y reintenta UNA vez
//  - si no puede renovar y el lease actual vence: cierra el pool y responde "no disponible" (jamás credenciales por defecto)
import pg from 'pg';
import { assertSecretsProvider, SecretsUnavailableError } from './secrets-provider.js';

export class DbUnavailableError extends Error {
  constructor(message = 'Base de datos no disponible: no hay credenciales válidas', opts) {
    super(message, opts);
    this.name = 'DbUnavailableError';
  }
}

// 28P01 = contraseña inválida (rol borrado), 28000 = autorización inválida, 57P01 = sesión terminada por el admin.
const CREDENTIAL_ERROR_CODES = new Set(['28P01', '28000', '57P01']);
export const isCredentialError = (err) =>
  CREDENTIAL_ERROR_CODES.has(err?.code) || /terminating connection|password authentication failed/i.test(err?.message || '');

export function defaultPoolFactory(env, log) {
  const host = env.DB_HOST, database = env.DB_NAME;
  if (!host || !database) throw new SecretsUnavailableError('Faltan DB_HOST y/o DB_NAME (configuración no secreta)');
  const port = Number(env.DB_PORT) || 5432;
  const ssl = env.DB_SSL === 'true' ? { rejectUnauthorized: true } : false;
  return (creds) => {
    const pool = new pg.Pool({
      host, port, database, ssl, user: creds.username, password: creds.password,
      max: Number(env.DB_POOL_MAX) || 5, idleTimeoutMillis: 30_000, connectionTimeoutMillis: 3000,
    });
    // Sin este handler, una conexión inactiva cortada por Postgres (usuario revocado) tumbaría el proceso.
    pool.on('error', (err) => log({ event: 'db.pool.idle_error', user: creds.username, code: err.code }));
    return pool;
  };
}

export function createDbManager({
  provider, poolFactory, log = () => {}, renewAtFraction = 0.8, retryMs = 2000, maxRetryMs = 15000,
}) {
  assertSecretsProvider(provider);
  if (!(renewAtFraction > 0 && renewAtFraction < 1)) throw new RangeError('renewAtFraction debe estar entre 0 y 1');

  let state = 'starting';   // starting | ready | unavailable | stopped
  let current = null;       // { pool, creds, expiresAt }
  let timer = null;
  let rotating = null;      // promesa en vuelo (single-flight)
  let retryDelay = retryMs;

  const clearTimer = () => { if (timer) { clearTimeout(timer); timer = null; } };
  const schedule = (ms, fn) => { clearTimer(); timer = setTimeout(fn, Math.max(0, ms)); timer.unref?.(); };

  async function connect() {
    const creds = await provider.getDatabaseCredentials();
    const pool = poolFactory(creds);
    try {
      const { rows } = await pool.query('SELECT current_user AS u');
      log({ event: 'db.connect.ok', db_user: rows[0].u, lease_id: creds.leaseId, lease_duration_s: creds.leaseDurationSeconds });
    } catch (err) {
      await pool.end().catch(() => {});
      await provider.revokeLease(creds.leaseId);
      throw err;
    }
    return { pool, creds, expiresAt: Date.now() + creds.leaseDurationSeconds * 1000 };
  }

  async function retire(old, why) {
    if (!old) return;
    await old.pool.end().catch(() => {});       // espera a las consultas en curso y cierra las conexiones
    await provider.revokeLease(old.creds.leaseId);
    log({ event: 'db.pool.retired', db_user: old.creds.username, why });
  }

  function planRenewal() {
    const lease = current.creds.leaseDurationSeconds * 1000;
    const inMs = lease * renewAtFraction - (Date.now() - (current.expiresAt - lease));
    log({ event: 'rotation.scheduled', db_user: current.creds.username, in_s: Number((Math.max(0, inMs) / 1000).toFixed(1)) });
    schedule(inMs, () => { rotate('lease-near-expiry').catch(() => {}); });
  }

  function rotate(reason) {
    if (state === 'stopped') return Promise.reject(new DbUnavailableError('detenido'));
    if (rotating) return rotating;                       // varias consultas fallidas a la vez => una sola rotación
    rotating = (async () => {
      log({ event: 'rotation.start', reason });
      try {
        const next = await connect();
        const old = current;
        current = next; state = 'ready'; retryDelay = retryMs;
        planRenewal();
        log({ event: 'rotation.done', reason, db_user: next.creds.username, previous_user: old?.creds.username ?? null });
        if (old) retire(old, 'rotated');                 // sin await: no demora a quien pidió la rotación
      } catch (err) {
        log({ event: 'rotation.failed', reason, error: err.message, code: err.code });
        const left = current ? current.expiresAt - Date.now() : 0;
        if (current && left > 0) {
          // el lease actual todavía sirve: reintentamos con backoff, pero NO más allá de su vencimiento
          const wait = Math.min(retryDelay, left + 10);   // el último intento cae justo al vencer el lease
          retryDelay = Math.min(retryDelay * 2, maxRetryMs);
          schedule(wait, () => { rotate('retry').catch(() => {}); });
        } else {
          await failClosed(`no se pudo renovar y el lease venció (${reason})`);
          retryDelay = Math.min(retryDelay * 2, maxRetryMs);
          schedule(retryDelay, () => { rotate('recovery').catch(() => {}); });
        }
        throw err;
      } finally { rotating = null; }
    })();
    rotating.catch(() => {});                            // evita "unhandled rejection" si nadie la espera
    return rotating;
  }

  async function failClosed(why) {
    const old = current; current = null;
    if (state !== 'unavailable') log({ event: 'fail_closed', why });
    state = 'unavailable';
    if (old) await old.pool.end().catch(() => {});       // cerramos conexiones: sin credenciales no hay acceso
  }

  return {
    get state() { return state; },
    isReady: () => state === 'ready',

    async start() {
      try { current = await connect(); } catch (err) {
        state = 'unavailable';
        log({ event: 'startup.failed', error: err.message });
        throw new SecretsUnavailableError(`El backend no puede arrancar sin credenciales de base de datos: ${err.message}`, { cause: err });
      }
      state = 'ready'; planRenewal();
    },

    async query(text, params) {
      for (let attempt = 0; ; attempt++) {
        if (state !== 'ready') throw new DbUnavailableError();
        try { return await current.pool.query(text, params); } catch (err) {
          if (!isCredentialError(err) || attempt > 0) throw err;
          log({ event: 'db.auth_failure', db_user: current?.creds.username, code: err.code });
          try { await rotate('auth-failure'); } catch (e) { throw new DbUnavailableError('No se pudo restablecer la conexión', { cause: e }); }
        }
      }
    },

    health() {
      return {
        state,
        db_user: current?.creds.username ?? null,
        lease_expires_in_s: current ? Math.max(0, Math.round((current.expiresAt - Date.now()) / 1000)) : null,
      };
    },

    async stop() {
      state = 'stopped'; clearTimer();
      const old = current; current = null;
      await retire(old, 'shutdown');
    },
  };
}

// Middleware FAIL-CLOSED: si no hay credenciales válidas, ningún endpoint de negocio responde.
export function requireDatabase(manager, audit = () => {}) {
  return (req, res, next) => {
    if (manager.isReady()) return next();
    audit({ event: 'request.blocked', reason: 'DB_UNAVAILABLE', method: req.method, path: req.path });
    res.status(503).json({ error: 'service_unavailable' });
  };
}
