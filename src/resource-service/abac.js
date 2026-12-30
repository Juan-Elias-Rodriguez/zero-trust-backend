// Predicados ABAC. Cada uno devuelve null si se cumple, o un código de motivo si NO se cumple.
// Todos leen SOLO los claims ya verificados (req.auth), el reloj del servidor y el recurso cargado por el servidor.

import net from 'node:net';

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

  // Red de origen permitida (IP). La IP es la de la CONEXIÓN TCP (req.ip); los encabezados X-Forwarded-For se ignoran
  // salvo que se declare TRUST_PROXY. Sin ALLOWED_CIDRS configurado se deniega todo (fail-closed).
  trustedNetwork: ({ ip, cfg }) => (cfg.allowedNetworks && ip && cfg.allowedNetworks.check(ip.address, ip.family) ? null : 'NETWORK_NOT_ALLOWED'),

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

// "10.0.0.0/8,::1/128" -> BlockList de Node. Lanza error si algún CIDR es inválido (el servicio no arranca).
export function parseCidrs(spec) {
  if (!spec || !spec.trim()) return null;           // sin configuración => trustedNetwork deniega siempre
  const list = new net.BlockList();
  for (const raw of spec.split(',').map((x) => x.trim()).filter(Boolean)) {
    const [addr, prefixStr] = raw.split('/');
    const family = net.isIP(addr);
    const prefix = Number(prefixStr);
    const max = family === 4 ? 32 : 128;
    if (!family || !Number.isInteger(prefix) || prefix < 0 || prefix > max) throw new Error(`ALLOWED_CIDRS contiene un CIDR inválido: ${raw}`);
    list.addSubnet(addr, prefix, family === 4 ? 'ipv4' : 'ipv6');
  }
  return list;
}

// Normaliza la IP del socket: "::ffff:10.0.0.5" (IPv4 mapeada en IPv6) se evalúa como IPv4.
export function normalizeIp(raw) {
  if (!raw) return null;
  const v4 = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(raw);
  const address = v4 ? v4[1] : raw;
  const family = net.isIP(address);
  return family ? { address, family: family === 4 ? 'ipv4' : 'ipv6' } : null;
}
