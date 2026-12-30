// Genera un par de claves de PRUEBA en ./.keys (carpeta ignorada por Git: NUNCA se versiona). Uso: node scripts/generate-keys.mjs [es256|rs256]
import { generateKeyPairSync } from 'node:crypto';
import { writeFileSync, mkdirSync } from 'node:fs';

const kind = (process.argv[2] || 'es256').toLowerCase();
const opts = { publicKeyEncoding: { type: 'spki', format: 'pem' }, privateKeyEncoding: { type: 'pkcs8', format: 'pem' } };
let pair;
if (kind === 'es256') pair = generateKeyPairSync('ec', { namedCurve: 'P-256', ...opts });          // curva P-256
else if (kind === 'rs256') pair = generateKeyPairSync('rsa', { modulusLength: 3072, ...opts });    // >= 2048 bits
else { console.error('Usá es256 o rs256'); process.exit(1); }

mkdirSync('.keys', { recursive: true });
writeFileSync(`.keys/${kind}-private.pem`, pair.privateKey, { mode: 0o600 });
writeFileSync(`.keys/${kind}-public.pem`, pair.publicKey);
console.log(`Generadas .keys/${kind}-private.pem y .keys/${kind}-public.pem (SOLO PRUEBA, no se versionan).`);
