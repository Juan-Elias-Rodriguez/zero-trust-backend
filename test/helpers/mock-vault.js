// VAULT SIMULADO para pruebas. Imita la API real del Database Secrets Engine:
//   GET /v1/database/creds/<rol>  -> crea un usuario REAL en PostgreSQL ejecutando infra/vault/creation.sql
//   PUT /v1/sys/leases/revoke     -> ejecuta infra/vault/revocation.sql (corta sesiones y borra el usuario)
// y revoca cada lease al vencer su TTL, como haría Vault. Lo único simulado es Vault; la base es PostgreSQL real.
import http from 'node:http';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import pg from 'pg';

const here = dirname(fileURLToPath(import.meta.url));
const SQL = (f) => readFileSync(join(here, '..', '..', 'infra', 'vault', f), 'utf8');
const stamp = (d) => d.toISOString().replace('T', ' ').replace(/\.\d+Z$/, '+0000'); // formato de {{expiration}} de Vault

export async function startMockVault({ pgConfig, token, ttlSeconds = 300, role = 'backend-service-role', onEvent = () => {} }) {
  const creation = SQL('creation.sql'), revocation = SQL('revocation.sql');
  const leases = new Map();      // lease_id -> { username, timer }
  const issuedPasswords = [];    // solo para que las pruebas verifiquen que NUNCA aparecen en logs
  let down = false, issued = 0, revoked = 0;

  async function runSql(template, vars) {
    const client = new pg.Client(pgConfig);          // conecta como vault_admin (CREATEROLE), no como superusuario
    await client.connect();
    try {
      let sql = template;
      for (const [k, v] of Object.entries(vars)) sql = sql.replaceAll(`{{${k}}}`, v);
      for (const stmt of sql.split(';').map((s) => s.trim()).filter(Boolean)) await client.query(stmt);
    } finally { await client.end(); }
  }

  async function revokeLease(id) {
    const l = leases.get(id);
    if (!l) return false;
    clearTimeout(l.timer); leases.delete(id);
    await runSql(revocation, { name: l.username });
    revoked++; onEvent({ event: 'mock-vault.lease.revoked', lease_id: id, username: l.username });
    return true;
  }

  const server = http.createServer(async (req, res) => {
    if (down) return req.socket.destroy();            // simula caída de red / Vault apagado
    const send = (code, obj) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(obj ? JSON.stringify(obj) : undefined); };
    if (req.headers['x-vault-token'] !== token) return send(403, { errors: ['permission denied'] });
    try {
      if (req.method === 'GET' && req.url === `/v1/database/creds/${role}`) {
        const username = `v-token-backend-s-${randomBytes(4).toString('hex')}-${Math.floor(Date.now() / 1000)}`;
        const password = randomBytes(12).toString('hex');
        issuedPasswords.push(password);
        await runSql(creation, { name: username, password, expiration: stamp(new Date(Date.now() + ttlSeconds * 1000)) });
        const lease_id = `database/creds/${role}/${randomBytes(8).toString('hex')}`;
        const timer = setTimeout(() => { revokeLease(lease_id).catch(() => {}); }, ttlSeconds * 1000); // expiración por TTL
        timer.unref();
        leases.set(lease_id, { username, timer });
        issued++; onEvent({ event: 'mock-vault.creds.issued', lease_id, username, ttl_s: ttlSeconds });
        return send(200, { lease_id, lease_duration: ttlSeconds, renewable: true, data: { username, password } });
      }
      if (req.method === 'PUT' && req.url === '/v1/sys/leases/revoke') {
        let raw = ''; for await (const c of req) raw += c;
        await revokeLease(JSON.parse(raw).lease_id);
        return send(204);
      }
      return send(404, { errors: ['unsupported path'] });
    } catch (err) { return send(500, { errors: [err.message] }); }
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));

  return {
    url: `http://127.0.0.1:${server.address().port}`,
    setDown: (v) => { down = v; },
    // lo que haría un admin de seguridad con "vault lease revoke -prefix database/creds/<rol>"
    revokeAll: async () => { for (const id of [...leases.keys()]) await revokeLease(id); },
    stats: () => ({ issued, revoked, active: leases.size }),
    issuedPasswords,
    activeUsernames: () => [...leases.values()].map((l) => l.username),
    async close() {
      for (const l of leases.values()) clearTimeout(l.timer);
      await new Promise((r) => server.close(r)); server.closeAllConnections?.();
    },
  };
}
