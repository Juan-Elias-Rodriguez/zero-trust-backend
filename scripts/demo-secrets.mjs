// Demo del ciclo de vida de las credenciales dinámicas (Checkpoint 4).
//   npm run demo:secrets        -> SIMULADO: Vault simulado (mock) + PostgreSQL REAL (necesita TEST_PG_ADMIN_URL y psql)
//   npm run demo:secrets:live   -> REAL: tu Vault y tu PostgreSQL de docker compose (necesita VAULT_ADDR, VAULT_TOKEN, DB_*)
// Las líneas JSON son los logs reales del backend. Las contraseñas nunca se imprimen.
import { createVaultProvider } from '../resource-service/src/secrets/vault-provider.js';
import { createDbManager, defaultPoolFactory, DbUnavailableError } from '../resource-service/src/secrets/db-manager.js';

const live = process.argv.includes('--live');
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const t0 = Date.now();
const stamp = () => `+${((Date.now() - t0) / 1000).toFixed(1).padStart(5)}s`;
const log = (e) => console.log(`${stamp()} ${JSON.stringify({ svc: 'backend', ...e })}`);
const say = (t) => console.log(`\n### ${t}`);

let manager, vault, fx;
if (live) {
  const provider = createVaultProvider(process.env, { log });
  manager = createDbManager({ provider, log, poolFactory: defaultPoolFactory(process.env, log), renewAtFraction: Number(process.env.LEASE_RENEW_FRACTION) || 0.8 });
} else {
  const { startMockVault } = await import('../test/helpers/mock-vault.js');
  const { createPgFixture, pgAvailable } = await import('../test/helpers/pg-fixture.js');
  if (!pgAvailable()) { console.error('Definí TEST_PG_ADMIN_URL=postgres://usuario:clave@host:puerto/postgres y tené psql instalado (o usá --live).'); process.exit(1); }
  fx = await createPgFixture();
  const token = 'token-de-demo-' + Math.random().toString(16).slice(2);
  vault = await startMockVault({ pgConfig: fx.vaultAdminConfig, token, ttlSeconds: 6, onEvent: (e) => console.log(`${stamp()} ${JSON.stringify({ svc: 'vault(simulado)', ...e })}`) });
  const env = { VAULT_ADDR: vault.url, VAULT_TOKEN: token, ...fx.appEnv };
  manager = createDbManager({ provider: createVaultProvider(env, { log }), log, poolFactory: defaultPoolFactory(env, log), renewAtFraction: 0.5, retryMs: 500, maxRetryMs: 2000 });
}

const q = async (label) => {
  try { const { rows } = await manager.query('SELECT current_user AS u'); console.log(`${stamp()} consulta ${label}: OK  usuario=${rows[0].u}`); }
  catch (e) { console.log(`${stamp()} consulta ${label}: ${e instanceof DbUnavailableError ? '503 (fail-closed)' : 'ERROR'}  ${e.message}`); }
};
const shutdown = async () => { await manager.stop().catch(() => {}); await vault?.close(); await fx?.drop(); };

try {
  say('1. Arranque: el backend pide credenciales a Vault y conecta a PostgreSQL con el usuario temporal');
  await manager.start();
  await q('inicial');

  if (live) {
    say('Modo real: el backend queda corriendo. Cada 20 s consulta la base. Probá en otra terminal:');
    console.log('   docker compose -f infra/docker-compose.yml exec -e VAULT_ADDR=http://127.0.0.1:8200 -e VAULT_TOKEN=<token-root-de-infra/.env> vault vault lease revoke -prefix database/creds/backend-service-role');
    console.log('   (Ctrl+C para terminar: revoca el lease actual)');
    process.on('SIGINT', async () => { await shutdown(); process.exit(0); });
    for (;;) { await wait(20_000); await q('periódica'); }
  }

  say('2. TTL corto (6 s en la demo; 5 min en el rol real). El backend rota ANTES de que venza, sin cortar consultas');
  for (let i = 0; i < 9; i++) { await wait(700); await q(`#${i + 1}`); }

  say('3. Un administrador revoca el lease a mano en Vault (el usuario se borra y se cortan sus sesiones)');
  await vault.revokeAll();
  await q('justo después de la revocación (se recupera sola)');
  await wait(600);

  say('4. Vault se cae: al vencer el lease el backend CIERRA el acceso (fail-closed), sin credenciales por defecto');
  vault.setDown(true);
  for (let i = 0; i < 12 && manager.state === 'ready'; i++) await wait(700);
  await wait(300);
  await q('con Vault caído');

  say('5. Vuelve Vault: el backend se restablece solo, sin reiniciar el proceso');
  vault.setDown(false);
  for (let i = 0; i < 20 && !manager.isReady(); i++) await wait(400);
  await q('con Vault de vuelta');
} finally { if (!live) await shutdown(); }
