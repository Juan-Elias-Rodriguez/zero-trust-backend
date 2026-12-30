# zero-trust-backend: Checkpoint 2, autenticación asimétrica (ES256)

Primer pilar técnico de la arquitectura Zero-Trust del proyecto final: **verificación explícita de identidad**
con JWT firmados con clave privada. Quien emite el token (`auth-service`) es el único que posee el secreto
de firma; quien lo recibe (`resource-service`) solo necesita la clave pública para comprobar que es auténtico.

Responde al diagnóstico del Checkpoint 1: los riesgos **R2** (endpoint público sin identidad) y **R3** (secretos
estáticos compartidos) se atacan acá con identidad verificable por servicio; **R1** (separar la clave de consulta
de la de ingesta) queda como primera tarea del siguiente paso.

## Estructura

```
auth-service/      Emisor: login y firma del JWT con la clave privada (iss, aud, sub, iat, exp, jti, kid)
resource-service/  Validador: middleware que carga la clave pública y rechaza todo lo que no cumpla
keys/              Par PEM de PRUEBA (ver keys/README.md)
config/            Variables NO secretas de cada servicio (puertos, audiencia, rutas a las claves)
scripts/           generate-keys.mjs (genera el par) y demo.mjs (demostración de rechazos)
test/              17 pruebas de aceptación
```

## Diagrama de secuencia

```mermaid
sequenceDiagram
    autonumber
    participant C as Cliente
    participant I as auth-service (Issuer)
    participant A as resource-service A (aud = resource-a)
    participant B as resource-service B (aud = resource-b)

    C->>I: POST /login {usuario, contraseña, audience: resource-a}
    Note over I: Verifica credenciales.<br/>Firma con la CLAVE PRIVADA (ES256).
    I-->>C: JWT {iss, aud=resource-a, sub, exp (5 min), jti}

    C->>A: GET /api/data  Authorization: Bearer JWT
    Note over A: 1) alg del header == ES256 (si no: 401)<br/>2) firma con CLAVE PÚBLICA<br/>3) iss, aud=resource-a, exp, sub
    A-->>C: 200 datos protegidos

    C->>B: GET /api/data  Authorization: Bearer (el mismo JWT)
    Note over B: Firma válida, pero aud=resource-a ≠ resource-b
    B-->>C: 401 (Token Confusion bloqueado)
```

## Por qué ES256 y no RS256

Elegí **ES256** (ECDSA con curva P-256 y SHA-256) como algoritmo por defecto.

| Criterio | ES256 | RS256 |
|---|---|---|
| Tamaño de clave para ~128 bits de seguridad | 256 bits (P-256) | 3072 bits |
| Tamaño de la firma | 64 bytes | 384 bytes con una clave de 3072 bits |
| Tamaño del token (viaja en cada pedido) | Menor | Mayor |
| Firmar (solo el emisor) | Rápido | Más lento con claves de 3072 |
| Verificar (todos los resource servers) | Algo más lento que RSA | Muy rápido |
| Compatibilidad | Amplia, pero algunos sistemas viejos solo soportan RSA | La más amplia |
| Riesgo de implementación | Cada firma necesita un aleatorio bueno (la librería lo resuelve) | Más simple de razonar |

**Decisión.** Los tokens viajan en cada llamada entre servicios, así que prefiero firma y clave chicas. La verificación
de ES256 es más lenta que la de RSA, pero a la escala de este proyecto no es un cuello de botella y no la medí;
si más adelante lo fuera, o si hay que integrar un sistema que solo entiende RSA, el cambio es una variable:
`JWT_ALG=RS256` con claves RSA de al menos 2048 bits (el script genera 3072). El código acepta **solo esos dos
algoritmos** y cada servicio usa **uno solo** a la vez; `none` y `HS256` no existen para él.

## Cómo evita cada ataque

| Ataque | Defensa | Dónde |
|---|---|---|
| `alg: none` (token sin firma) | El algoritmo lo fija el servidor. Si el header trae otro, 401 explícito (`ALG_NOT_ALLOWED`) antes de verificar nada | `resource-service/src/jwt-middleware.js` |
| Confusión de algoritmo (HS256 con la clave pública como secreto) | Misma whitelist de un solo algoritmo; además `algorithms: [alg]` en la librería | ídem |
| Token Confusion (token de A usado en B) | `aud` debe ser igual a la audiencia de **este** servicio | ídem |
| Payload alterado | La firma deja de coincidir | ídem |
| Token expirado o sin `exp` | `exp` obligatorio, vida de 5 minutos, tolerancia de reloj de 5 s | ídem |
| Emisor falso | `iss` debe coincidir | ídem |
| Clave débil | `jose` rechaza RSA menor a 2048 bits y curvas distintas de P-256 en ES256 | al importar la clave |
| Secretos en el código | Las rutas de las claves y la contraseña demo salen de variables de entorno; si falta una, el servicio no arranca | `config/*.env`, `.env` |
| Fuga del motivo del rechazo | Por defecto el 401 es genérico; el motivo solo se muestra con `EXPOSE_REJECTION_REASON=true` (demo) y siempre se registra en el log | `jwt-middleware.js` |

## Cómo ejecutarlo localmente

Requisitos: Node 22.9 o superior (probado con Node 22) y npm.

```bash
git clone https://github.com/Juan-Elias-Rodriguez/zero-trust-backend
cd zero-trust-backend
npm install
```

**1. Prueba rápida (sin configurar nada).** Levanta emisor y dos servicios con las claves de `keys/`,
usa una contraseña aleatoria y muestra qué se acepta y qué se rechaza:

```bash
npm run demo
```

**2. Pruebas automáticas** (17 casos; generan sus propias claves temporales):

```bash
npm test
```

**3. Los tres servicios por separado.** Copiá `.env.example` a `.env` y completá `DEMO_PASSWORD` con una contraseña tuya
(el `.env` está en `.gitignore`). Después, en tres terminales:

```bash
npm run start:auth        # http://localhost:4000
npm run start:resource-a  # http://localhost:4001  (aud = resource-a)
npm run start:resource-b  # http://localhost:4002  (aud = resource-b)
```

Pedí un token para A y probalo (en Git Bash o Linux/macOS; en PowerShell usá `curl.exe`):

```bash
TOKEN=$(curl -s -X POST localhost:4000/login -H 'content-type: application/json' \
  -d '{"username":"ana","password":"TU_CONTRASEÑA","audience":"resource-a"}' \
  | node -pe 'JSON.parse(require("fs").readFileSync(0)).access_token')

curl -i localhost:4001/api/data -H "Authorization: Bearer $TOKEN"   # 200
curl -i localhost:4002/api/data -H "Authorization: Bearer $TOKEN"   # 401 AUDIENCE_MISMATCH
curl -i localhost:4001/api/data                                     # 401 MISSING_TOKEN
```

**Rechazo por discrepancia de audiencia:** es la segunda llamada de arriba (token de A en B).

**Rechazo por token expirado.** Está cubierto por la prueba automática `EXPIRADO`. Para verlo a mano:
poné `TOKEN_TTL_SECONDS=1` en `config/auth.env`, reiniciá `start:auth`, pedí un token y esperá unos 7 segundos
(1 s de vida más 5 s de tolerancia de reloj) antes de usarlo: el resource-service responde 401 `TOKEN_EXPIRED`.
Volvé el valor a 300 cuando termines.

**Rechazo por `alg: none`:** lo ejecuta `npm run demo` y las pruebas `ALG NONE`.

## Qué se probó y qué no

- 17 pruebas automáticas pasan en Node 22: camino feliz, claims, audiencia, `alg: none` (token falso y token legítimo
  con el header alterado), HS256, payload alterado, firma de otra clave, expirado, emisor falso, sin `exp`,
  basura en el header, 401 genérico por defecto, RS256 de 3072 bits y arranque seguro.
- Se corrieron los tres procesos reales con `curl` (200 en A, 401 por audiencia en B, 401 sin token).
- **No** probé estas pruebas en Windows ni con Node 24.
- Límites conocidos y a propósito (se resuelven en los próximos checkpoints): un solo usuario demo, sin refresh tokens,
  sin revocación, sin límite de intentos de login, sin roles dentro del token y una sola clave pública fija (sin JWKS).

## Sobre las claves de `keys/`

Son claves de **prueba** generadas para este ejercicio y se versionan porque la consigna lo pide. No protegen nada
y no se usan en ningún otro lado. En un sistema real la clave privada no se sube a git y vive solo en el emisor;
el Módulo 4 la reemplaza por entrega dinámica desde Vault. Antes de cada commit conviene revisar con `git status`
que no se cuele un `.env`.

## Qué viene después

- Módulo 3: RBAC/ABAC con roles dentro de estos mismos tokens.
- Refresh token rotation y revocación.
- Módulo 4: rotación automática de claves y secretos dinámicos con Vault/Doppler; clave de consulta separada de la de ingesta (R1 del diagnóstico).

## Uso de IA

Este repositorio se desarrolló con asistencia de IA (Claude). El código se ejecutó y las pruebas se corrieron antes de entregarlo;
las decisiones de diseño (algoritmo, claims, whitelist) están justificadas arriba para poder defenderlas.
