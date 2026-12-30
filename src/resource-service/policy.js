// Política de autorización DECLARATIVA: Rol -> Recurso -> Operación -> Atributos requeridos.
// Mínimo privilegio: roles específicos, sin comodines. Los roles críticos solo se obtienen por JIT.

export const ROLES = {
  reader: 'Lee registros de su propio departamento',
  editor: 'Crea registros y edita los propios',
  'records-admin': 'CRÍTICO, solo JIT: elimina registros de su departamento',
  'data-exporter': 'CRÍTICO, solo JIT: exporta todos los registros (datos sensibles)',
};
export const JIT_ONLY_ROLES = ['records-admin', 'data-exporter'];

// abac: nombres de predicados definidos en abac.js. Todos deben cumplirse además del rol.
export const POLICY = {
  records: {
    read:   { roles: ['reader', 'editor'], abac: ['sameDept'] },
    create: { roles: ['editor'], abac: ['mfa'] },
    update: { roles: ['editor'], abac: ['mfa', 'isOwner'] },
    delete: { roles: ['records-admin'], abac: ['mfa', 'jit', 'sameDept', 'trustedNetwork'] },
  },
  exports: {
    read: { roles: ['data-exporter'], abac: ['mfa', 'jit', 'businessHours', 'trustedNetwork'] },
  },
  // Checkpoint 4: diagnóstico de la conexión efímera a la base. Operación sensible => solo con elevación JIT.
  db: {
    inspect: { roles: ['records-admin'], abac: ['mfa', 'jit', 'trustedNetwork'] },
  },
};

// Validación al arrancar: si la política es insegura, el servicio no inicia.
export function validatePolicy(policy = POLICY, roles = ROLES) {
  for (const [resource, ops] of Object.entries(policy)) {
    for (const [op, rule] of Object.entries(ops)) {
      if (!rule.roles?.length) throw new Error(`${resource}.${op}: sin roles definidos`);
      for (const r of rule.roles) {
        if (r.includes('*')) throw new Error(`${resource}.${op}: comodín no permitido (${r})`);
        if (!(r in roles)) throw new Error(`${resource}.${op}: rol desconocido (${r})`);
      }
      if (JIT_ONLY_ROLES.some((r) => rule.roles.includes(r)) && !rule.abac.includes('jit')) {
        throw new Error(`${resource}.${op}: una operación crítica debe exigir el atributo jit`);
      }
    }
  }
}
