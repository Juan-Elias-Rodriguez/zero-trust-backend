// Genera la matriz Rol -> Recurso -> Operación -> Atributos desde la política REAL del código.
import { POLICY, ROLES } from '../src/resource-service/policy.js';

const ROUTES = {
  'records.read': 'GET /api/records, GET /api/records/:id',
  'records.create': 'POST /api/records',
  'records.update': 'PUT /api/records/:id',
  'records.delete': 'DELETE /api/records/:id',
  'exports.read': 'GET /api/exports/records',
  'db.inspect': 'GET /api/db/whoami',
};
const ATTR = {
  sameDept: 'attr.dept igual al dept del recurso',
  mfa: 'attr.mfa = true',
  isOwner: 'sub igual al dueño del recurso',
  jit: 'attr.jit = true (token elevado)',
  businessHours: 'dentro de la ventana horaria',
  trustedNetwork: 'IP de origen dentro de ALLOWED_CIDRS',
};
console.log('| Rol | Recurso | Operación | Rutas | Atributos contextuales requeridos |');
console.log('|---|---|---|---|---|');
for (const [res, ops] of Object.entries(POLICY)) {
  for (const [op, rule] of Object.entries(ops)) {
    for (const role of rule.roles) {
      console.log(`| \`${role}\` | ${res} | ${op} | ${ROUTES[`${res}.${op}`]} | ${rule.abac.map((a) => ATTR[a]).join('; ')} |`);
    }
  }
}
console.log('\nRoles:');
for (const [r, d] of Object.entries(ROLES)) console.log(`- \`${r}\`: ${d}`);
