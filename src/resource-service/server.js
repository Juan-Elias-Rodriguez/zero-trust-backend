// Arranque del resource-service. FAIL-CLOSED: si no se pueden obtener credenciales de base desde Vault,
// el proceso termina con error. No existe ningún camino que arranque con variables vacías o credenciales por defecto.
import { createResourceApp } from './app.js';
import { createVaultProvider } from './secrets/vault-provider.js';
import { createDbManager, defaultPoolFactory } from './secrets/db-manager.js';

const audience = process.env.RESOURCE_AUDIENCE || 'resource';
const log = (e) => console.log(JSON.stringify({ ts: new Date().toISOString(), svc: audience, ...e }));

let db;
try {
  const provider = createVaultProvider(process.env, { log });
  db = createDbManager({
    provider, log, poolFactory: defaultPoolFactory(process.env, log),
    renewAtFraction: Number(process.env.LEASE_RENEW_FRACTION) || 0.8,
  });
  await db.start();
} catch (err) {
  log({ event: 'startup.aborted', error: err.message });
  process.exit(1);
}

const app = await createResourceApp(process.env, { db });
const port = Number(process.env.PORT) || 4001;
const server = app.listen(port, () => log({ event: 'listening', port }));

async function shutdown(signal) {
  log({ event: 'shutdown', signal });
  server.close();
  await db.stop();                 // cierra el pool y REVOCA el lease: no quedan credenciales vivas
  process.exit(0);
}
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
