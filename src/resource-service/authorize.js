// Middleware de autorización híbrido: RBAC (rol) y luego ABAC (atributos).
// Regla de oro: roles y atributos SOLO se leen del JWT ya verificado (req.auth).
// Nunca de req.body, req.query ni encabezados enviados por el cliente.
import { PREDICATES, normalizeIp } from './abac.js';

export function createAuthorize({ policy, cfg, now, audit }) {
  /**
   * @param {string} resource
   * @param {string} operation
   * @param {object} [opts]
   * @param {(req) => object|null|undefined} [opts.load]  carga el recurso en el SERVIDOR para evaluar ABAC
   */
  return function authorize(resource, operation, { load } = {}) {
    const rule = policy[resource]?.[operation];
    if (!rule) throw new Error(`Sin política para ${resource}.${operation}`);

    return (req, res, next) => {
      const claims = req.auth;
      const base = {
        sub: claims.sub, jti: claims.jti, resource, operation, method: req.method, path: req.path, ip: req.ip,
        aud: claims.aud, roles: Array.isArray(claims.roles) ? claims.roles : [],
      };
      const deny = (status, reason) => {
        audit({ ...base, decision: 'DENY', reason, jit: claims.attr?.jit === true });
        res.status(status).json(cfg.exposeReason ? { error: 'forbidden', reason } : { error: 'forbidden' });
      };

      // Claims malformados (aunque estén firmados) no otorgan nada.
      if (!Array.isArray(claims.roles) || claims.roles.some((r) => typeof r !== 'string')
          || typeof claims.attr !== 'object' || claims.attr === null) {
        return deny(403, 'CLAIMS_MALFORMED');
      }

      // RBAC: ¿algún rol del token está permitido para esta operación?
      if (!rule.roles.some((r) => claims.roles.includes(r))) return deny(403, 'ROLE_NOT_ALLOWED');

      // El recurso se carga DESPUÉS del RBAC y lo carga el servidor.
      let target;
      if (load) {
        target = load(req);
        if (!target) {
          audit({ ...base, decision: 'DENY', reason: 'NOT_FOUND' });
          return res.status(404).json({ error: 'not_found' });
        }
      }

      // ABAC: todos los predicados deben cumplirse.
      for (const name of rule.abac) {
        const failed = PREDICATES[name]({ claims, resource: target, now: now(), cfg, ip: normalizeIp(req.ip) });
        if (failed) return deny(403, failed);
      }

      audit({ ...base, decision: 'ALLOW', reason: 'OK', jit: claims.attr.jit === true, attr: claims.attr.jit ? { elevated_role: claims.attr.elevated_role } : undefined });
      req.resource = target;
      next();
    };
  };
}
