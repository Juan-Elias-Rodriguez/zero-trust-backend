// Verifica que la clave privada de firma llegó POR ENTORNO (inyectada por Doppler en memoria) y que sirve para firmar.
// Imprime solo la huella (SHA-256) de la clave PÚBLICA, que no es secreta. NUNCA imprime la clave privada.
// Uso en CI:  doppler run -- node scripts/verify-signing-key.mjs
import { createPublicKey, createHash } from 'node:crypto';
import { SignJWT, jwtVerify, importPKCS8, importSPKI } from 'jose';

const pem = process.env.PRIVATE_KEY_PEM;
if (!pem) { console.error('FALLA (fail-closed): PRIVATE_KEY_PEM no está en el entorno. ¿Corriste con "doppler run --"?'); process.exit(1); }

const normalized = pem.replace(/\\n/g, '\n');
const alg = process.env.JWT_ALG || 'ES256';
try {
  const pub = createPublicKey(normalized);
  const spki = pub.export({ type: 'spki', format: 'pem' });
  const jwt = await new SignJWT({ probe: true }).setProtectedHeader({ alg }).setIssuedAt().setExpirationTime('60s').sign(await importPKCS8(normalized, alg));
  await jwtVerify(jwt, await importSPKI(spki, alg), { algorithms: [alg] });
  const fp = createHash('sha256').update(pub.export({ type: 'spki', format: 'der' })).digest('hex').slice(0, 16);
  console.log(`OK: la clave de firma (${alg}) llegó por entorno, firma y verifica. Huella pública: ${fp}`);
} catch (err) {
  console.error(`FALLA: la clave inyectada no es válida (${err.name}).`); // sin detalles: podrían filtrar contenido
  process.exit(1);
}
