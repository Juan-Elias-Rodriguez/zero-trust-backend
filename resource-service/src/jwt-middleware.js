// Middleware de validación asimétrica. Solo necesita la clave PÚBLICA.
import { jwtVerify, decodeProtectedHeader } from 'jose';

const REJECTION = {
  ERR_JWT_EXPIRED: 'TOKEN_EXPIRED',
  ERR_JWS_SIGNATURE_VERIFICATION_FAILED: 'BAD_SIGNATURE',
  ERR_JWS_INVALID: 'MALFORMED_TOKEN',
  ERR_JWT_INVALID: 'MALFORMED_TOKEN',
};

function reasonFor(err) {
  if (err.code === 'ERR_JWT_CLAIM_VALIDATION_FAILED') {
    if (err.claim === 'aud') return 'AUDIENCE_MISMATCH';
    if (err.claim === 'iss') return 'ISSUER_MISMATCH';
    return 'CLAIM_INVALID';
  }
  return REJECTION[err.code] || 'INVALID_TOKEN';
}

/**
 * @param {object} o
 * @param {CryptoKey|KeyObject} o.publicKey  clave pública ya importada
 * @param {string} o.alg        UN solo algoritmo permitido, definido por el servidor
 * @param {string} o.issuer     iss esperado
 * @param {string} o.audience   aud esperado: ESTE servicio
 * @param {boolean} o.exposeReason  si es true, el 401 incluye el motivo (solo demo/tests)
 * @param {() => Date} o.now  reloj (inyectable en pruebas)
 */
export function createJwtMiddleware({ publicKey, alg, issuer, audience, exposeReason = false, logger = console, now = () => new Date() }) {
  return async function requireJwt(req, res, next) {
    const reject = (reason) => {
      logger.warn?.(`[jwt] rechazado: ${reason} (${req.method} ${req.path})`);
      res.set('WWW-Authenticate', 'Bearer error="invalid_token"');
      res.status(401).json(exposeReason ? { error: 'unauthorized', reason } : { error: 'unauthorized' });
    };

    const header = req.headers.authorization || '';
    const [scheme, token] = header.split(' ');
    if (scheme !== 'Bearer' || !token) return reject('MISSING_TOKEN');

    // 1) El algoritmo lo decide el SERVIDOR, nunca el header del token.
    //    Falla explícita ante alg:none, HS256 (confusión de algoritmo) o cualquier otro.
    let tokenHeader;
    try {
      tokenHeader = decodeProtectedHeader(token);
    } catch {
      return reject('MALFORMED_TOKEN');
    }
    if (tokenHeader.alg !== alg) return reject('ALG_NOT_ALLOWED');

    // 2) Firma + iss + aud + exp. `algorithms` repite la whitelist dentro de la librería.
    try {
      const { payload } = await jwtVerify(token, publicKey, {
        algorithms: [alg],
        issuer,
        audience,
        requiredClaims: ['exp', 'iss', 'aud', 'sub'],
        clockTolerance: 5, // segundos de desfase de reloj permitidos
        currentDate: now(), // reloj inyectable: permite probar la expiración JIT sin esperar
      });
      req.auth = payload;
      return next();
    } catch (err) {
      return reject(reasonFor(err));
    }
  };
}
