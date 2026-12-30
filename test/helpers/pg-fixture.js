// Base PostgreSQL REAL de prueba. Se activa con TEST_PG_ADMIN_URL=postgres://usuario:clave@host:puerto/postgres
// (un superusuario de TU entorno de prueba; no se versiona nada). Crea una base temporal con el MISMO infra/postgres/init.sql
// que usa docker compose, y la borra al terminar.
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import pg from 'pg';

const INIT_SQL = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'infra', 'postgres', 'init.sql');

export const pgAvailable = () =>
  Boolean(process.env.TEST_PG_ADMIN_URL) && spawnSync('psql', ['--version']).status === 0;

export async function createPgFixture() {
  const admin = new URL(process.env.TEST_PG_ADMIN_URL);
  const dbName = `zt_${randomBytes(4).toString('hex')}`;
  const vaultPw = randomBytes(12).toString('hex');
  const conn = (db, user = decodeURIComponent(admin.username), password = decodeURIComponent(admin.password)) =>
    ({ host: admin.hostname, port: Number(admin.port) || 5432, user, password, database: db });

  const root = new pg.Client(conn('postgres')); await root.connect();
  await root.query(`CREATE DATABASE ${dbName}`); await root.end();

  const r = spawnSync('psql', ['-X', '-q', '-v', 'ON_ERROR_STOP=1', '-v', `vault_pw=${vaultPw}`,
    '-h', admin.hostname, '-p', String(admin.port || 5432), '-U', decodeURIComponent(admin.username), '-d', dbName, '-f', INIT_SQL],
  { env: { ...process.env, PGPASSWORD: decodeURIComponent(admin.password) }, encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`init.sql falló: ${r.stderr}`);

  const seed = new pg.Client(conn(dbName)); await seed.connect();
  await seed.query(`INSERT INTO records (title, owner, dept) VALUES ('seed', 'ana', 'qa')`); await seed.end();

  return {
    dbName,
    vaultAdminConfig: conn(dbName, 'vault_admin', vaultPw),
    appEnv: { DB_HOST: admin.hostname, DB_PORT: String(admin.port || 5432), DB_NAME: dbName },
    adminQuery: async (sql) => { const c = new pg.Client(conn(dbName)); await c.connect(); try { return await c.query(sql); } finally { await c.end(); } },
    async drop() {
      const c = new pg.Client(conn('postgres')); await c.connect();
      await c.query(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '${dbName}'`);
      await c.query(`DROP DATABASE IF EXISTS ${dbName}`);
      const { rows } = await c.query(`SELECT rolname FROM pg_roles WHERE rolname LIKE 'v-token-%'`);
      for (const { rolname } of rows) await c.query(`DROP ROLE IF EXISTS "${rolname}"`);
      await c.query('DROP ROLE IF EXISTS vault_admin'); await c.query('DROP ROLE IF EXISTS app_rw');
      await c.end();
    },
  };
}
