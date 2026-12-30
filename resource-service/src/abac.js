// Predicados ABAC. Cada uno devuelve null si se cumple, o un código de motivo si NO se cumple.
// Todos leen SOLO los claims ya verificados (req.auth), el reloj del servidor y el recurso cargado por el servidor.

function minutesOfDay(date, offsetMinutes) {
  const utc = date.getUTCHours() * 60 + date.getUTCMinutes();
  return (((utc + offsetMinutes) % 1440) + 1440) % 1440;
}

export const PREDICATES = {
  // Segundo factor verificado al emitir el token.
  mfa: ({ claims }) => (claims.attr?.mfa === true ? null : 'MFA_REQUIRED'),

  // El token debe ser un token elevado (JIT), no uno base.
  jit: ({ claims }) => (claims.attr?.jit === true ? null : 'JIT_ELEVATION_REQUIRED'),

  // El recurso debe pertenecer al mismo departamento que el sujeto.
  sameDept: ({ claims, resource }) =>
    !resource || resource.dept === claims.attr?.dept ? null : 'DEPARTMENT_MISMATCH',

  // El recurso debe ser del propio usuario (un rol general + atributo, sin "rol por recurso").
  isOwner: ({ claims, resource }) => (resource && resource.owner === claims.sub ? null : 'NOT_OWNER'),

  // Ventana horaria permitida (hora local configurable, por ejemplo 09:00-18:00).
  businessHours: ({ now, cfg }) => {
    const m = minutesOfDay(now, cfg.tzOffsetMinutes);
    return m >= cfg.windowStartMin && m < cfg.windowEndMin ? null : 'OUTSIDE_TIME_WINDOW';
  },
};

export function parseWindow(spec = '09:00-18:00') {
  const m = /^(\d{2}):(\d{2})-(\d{2}):(\d{2})$/.exec(spec);
  if (!m) throw new Error('ACCESS_WINDOW debe tener el formato HH:MM-HH:MM');
  const start = Number(m[1]) * 60 + Number(m[2]);
  const end = Number(m[3]) * 60 + Number(m[4]);
  if (!(start < end && end <= 1440)) throw new Error('ACCESS_WINDOW inválida');
  return { windowStartMin: start, windowEndMin: end };
}
