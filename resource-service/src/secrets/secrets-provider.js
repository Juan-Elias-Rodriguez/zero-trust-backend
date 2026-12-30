// CAPA DE ABSTRACCIÓN DE SECRETOS (patrón adaptador).
// El resto del backend NO sabe de dónde salen las credenciales de la base: solo conoce esta interfaz.
// Hoy hay un adaptador (Vault). Mañana podría haber otro (AWS Secrets Manager, un sidecar que escribe un
// volumen, etc.) sin tocar el pool, los endpoints ni la autorización.
//
// Interfaz (duck typing):
//   getDatabaseCredentials(): Promise<{ username, password, leaseId, leaseDurationSeconds }>
//   revokeLease(leaseId):     Promise<void>   (mejor esfuerzo; nunca debe tirar excepción hacia afuera)

export class SecretsUnavailableError extends Error {
  constructor(message, { cause } = {}) {
    super(message, { cause });
    this.name = 'SecretsUnavailableError';
  }
}

export function assertSecretsProvider(provider) {
  for (const m of ['getDatabaseCredentials', 'revokeLease']) {
    if (typeof provider?.[m] !== 'function') throw new TypeError(`SecretsProvider inválido: falta ${m}()`);
  }
  return provider;
}
