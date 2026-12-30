# zero-trust-backend: identidad asimétrica y autorización contextual JIT

Backend de referencia Zero-Trust que se construye por checkpoints sobre este mismo repositorio.

- **Checkpoint 2 (hecho): identidad.** **Verificación explícita de identidad** con JWT firmados con clave privada.
- **Checkpoint 3 (este estado): autorización.** RBAC + ABAC con roles mínimos y **elevación Just-In-Time** de 15 minutos. Ver la sección [Checkpoint 3](#checkpoint-3-autorización-rbacabac-y-elevación-jit).

La base del Checkpoint 2:  Quien emite el token (`auth-service`) es el único que posee el secreto
de firma; quien lo recibe (`resource-service`) solo necesita la clave pública para comprobar que es auténtico.

Responde al diagnóstico del Checkpoint 1: los riesgos **R2** (endpoint público sin identidad) y **R3** (secretos
estáticos compartidos) se atacan acá con identidad verificable por servicio; **R1** (separar la clave de consulta
de la de ingesta) queda como primera tarea del siguiente paso.

## Estructura

```
auth-service/      Emisor: login y firma del JWT con la clave privada (iss, aud, sub, iat, exp, jti, kid)
resource-service/  Validador: middleware que carga la clave pública y rechaza todo lo que no cumpla
keys/              Par PEM de PRUEBA (ver keys/README.md)
config/            Variables NO secretas de cada servicio (puertos, audiencia, rutas a las claves) y users.json (roles y departamentos de demo)
scripts/           generate-keys.mjs, demo.mjs (rechazos de identidad), demo-authz.mjs (RBAC/ABAC/JIT) y print-matrix.mjs
test/              38 pruebas de aceptación (17 de identidad y 21 de autorización)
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

**2. Pruebas automáticas** (38 casos; generan sus propias claves, contraseña y código MFA temporales):

```bash
npm test
```

**3. Los tres servicios por separado.** Copiá `.env.example` a `.env` y completá `DEMO_PASSWORD` y `MFA_SIMULATION_CODE` con valores tuyos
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

- 38 pruebas automáticas pasan en Node 22 (17 de identidad y 21 de autorización, descritas en el Checkpoint 3). Las de identidad cubren: camino feliz, claims, audiencia, `alg: none` (token falso y token legítimo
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

---

# Checkpoint 3: autorización RBAC/ABAC y elevación JIT

Con la identidad resuelta (Checkpoint 2), este checkpoint responde **qué puede hacer** quien se autentica y **bajo qué condiciones**,
y elimina los privilegios permanentes (*standing privileges*) sobre las dos acciones críticas del sistema: **borrar registros** y **exportar datos sensibles**.

## Cómo está armado

| Pieza | Archivo | Qué hace |
|---|---|---|
| Claims de autorización | `auth-service/src/app.js` | El JWT lleva `roles[]` y `attr{dept, mfa, jit}` firmados. Los roles salen de `config/users.json`, nunca del cliente |
| Elevación JIT | `auth-service/src/app.js` (`POST /auth/elevate`) | Token nuevo de **15 minutos como máximo** con el rol crítico agregado |
| Política declarativa | `resource-service/src/policy.js` | Rol, recurso, operación y atributos exigidos en una sola tabla; se valida al arrancar |
| Predicados ABAC | `resource-service/src/abac.js` | MFA, token elevado, mismo departamento, dueño del recurso y ventana horaria |
| Middleware híbrido | `resource-service/src/authorize.js` | Primero RBAC (rol), después carga el recurso en el servidor y evalúa ABAC. Registra cada decisión |

Decisiones de diseño:

- **Pocos roles generales + atributos** (no *role explosion*): `reader`, `editor` y dos roles críticos. Que alguien edite *solo lo suyo* es el atributo `isOwner`, no un rol por registro.
- **Sin comodines.** `validatePolicy` impide arrancar si algún rol contiene `*`, si un rol no existe o si una operación con rol crítico no exige `attr.jit`.
- **Los roles críticos no pueden ser permanentes.** Si `config/users.json` le diera `records-admin` a un usuario de forma fija, el `auth-service` no arranca.
- **No confianza en el cliente.** El middleware solo lee `req.auth`, que sale del JWT ya verificado. Roles en el body, en la query o en encabezados como `x-roles` se ignoran (hay una prueba que lo demuestra). Hasta el dueño y el departamento de un registro nuevo salen del token.
- **Expiración forzada.** El tope de 15 minutos está en el código (`MAX_JIT_TTL_SECONDS = 900`): si `JIT_TTL_SECONDS` es mayor, el servicio no inicia. Una prueba avanza el reloj: a los 14 minutos el token sirve y a los 16 devuelve 401 `TOKEN_EXPIRED`.
- **Sin cadena de elevaciones.** No se puede elevar desde un token que ya es JIT.

## Matriz de validación de claims y roles

Generada desde la política real del código con `npm run matrix`, así que no se desfasa de la implementación:

| Rol | Recurso | Operación | Rutas | Atributos contextuales requeridos |
|---|---|---|---|---|
| `reader` | records | read | GET /api/records, GET /api/records/:id | attr.dept igual al dept del recurso |
| `editor` | records | read | GET /api/records, GET /api/records/:id | attr.dept igual al dept del recurso |
| `editor` | records | create | POST /api/records | attr.mfa = true |
| `editor` | records | update | PUT /api/records/:id | attr.mfa = true; sub igual al dueño del recurso |
| `records-admin` | records | delete | DELETE /api/records/:id | attr.mfa = true; attr.jit = true (token elevado); attr.dept igual al dept del recurso |
| `data-exporter` | exports | read | GET /api/exports/records | attr.mfa = true; attr.jit = true (token elevado); dentro de la ventana horaria |

Roles:
- `reader`: Lee registros de su propio departamento
- `editor`: Crea registros y edita los propios
- `records-admin`: CRÍTICO, solo JIT: elimina registros de su departamento
- `data-exporter`: CRÍTICO, solo JIT: exporta todos los registros (datos sensibles)

Además de lo de la tabla, todo endpoint protegido exige un JWT válido (firma, `iss`, `aud`, `exp`). Un rol con firma válida pero sin permiso recibe **403**; un token inválido, expirado o para otra audiencia recibe **401**.

## Diagrama de secuencia de la elevación JIT

```mermaid
sequenceDiagram
    autonumber
    participant U as Usuario (ana)
    participant I as auth-service
    participant R as resource-service

    U->>I: POST /login {usuario, contraseña, audience}
    I-->>U: Token base {roles:[reader,editor], attr:{mfa:false, jit:false}} (5 min)
    U->>R: DELETE /api/records/r1 (token base)
    R-->>U: 403 ROLE_NOT_ALLOWED (no hay privilegio permanente)

    U->>I: POST /auth/elevate {role, justification, mfa_code} + token base
    Note over I: 1) Verifica firma y claims del token base<br/>2) No viene de un token ya elevado<br/>3) ana es elegible para ese rol (config del servidor)<br/>4) Justificación de 15 a 200 caracteres<br/>5) Código MFA simulado válido
    alt todas las condiciones se cumplen
        I-->>U: Token JIT {roles:[reader,editor,records-admin], attr:{mfa:true, jit:true, justification}} exp = ahora + 15 min
        U->>R: DELETE /api/records/r1 (token JIT)
        Note over R: Firma, iss, aud, exp, RBAC (records-admin), ABAC (mfa, jit, mismo depto)
        R-->>U: 204 (se registra ALLOW con jit=true)
    else alguna condición falla
        I-->>U: 400/403 con motivo (se registra DENY)
    end
    Note over U,R: A los 15 minutos el token vence solo: el siguiente pedido recibe 401 TOKEN_EXPIRED
```

## Evidencia de logs de validación

Salida real de `npm run demo:authz`, corrida el 30/12/2026. Cada línea es un evento JSON de auditoría (la contraseña y el código MFA son aleatorios por corrida y no aparecen). Se ven un acceso **permitido con el rol adecuado** (casos 1, 4 y 7) y accesos **rechazados por una condición ABAC no cumplida** (casos 3 y 8).

> Aclaración: para no depender de la hora en que se corre, la demo usa dos instancias del resource-service con una zona horaria simulada: una donde "ahora" son las 12:00 y otra donde son las 03:00. Por eso el caso 7 cae dentro de la ventana 09:00-18:00 y el 8 fuera.

```text
{"ts":"2026-12-30T17:41:33.747Z","svc":"auth-service","event":"login","result":"ALLOW","sub":"luis","roles":["reader"],"mfa":true}
{"ts":"2026-12-30T17:41:33.762Z","svc":"auth-service","event":"login","result":"ALLOW","sub":"ana","roles":["reader","editor"],"mfa":false}
{"ts":"2026-12-30T17:41:33.766Z","svc":"auth-service","event":"login","result":"ALLOW","sub":"ana","roles":["reader","editor"],"mfa":true}

### 1. luis (reader) lee registros de su departamento: PERMITIDO
{"ts":"2026-12-30T17:41:33.770Z","svc":"resource-a","sub":"luis","jti":"83c2e44a-93d5-4744-88bf-c595b95c4763","resource":"records","operation":"read","method":"GET","path":"/api/records","aud":"resource-a","roles":["reader"],"decision":"ALLOW","reason":"OK","jit":false}
--> HTTP 200

### 2. luis (reader) intenta crear: RECHAZADO por RBAC (rol)
{"ts":"2026-12-30T17:41:33.774Z","svc":"resource-a","sub":"luis","jti":"83c2e44a-93d5-4744-88bf-c595b95c4763","resource":"records","operation":"create","method":"POST","path":"/api/records","aud":"resource-a","roles":["reader"],"decision":"DENY","reason":"ROLE_NOT_ALLOWED","jit":false}
--> HTTP 403

### 3. ana sin MFA intenta crear: RECHAZADO por ABAC (attr.mfa=false)
{"ts":"2026-12-30T17:41:33.777Z","svc":"resource-a","sub":"ana","jti":"8ebf5d10-3a7a-4193-8a72-ffb6e4404209","resource":"records","operation":"create","method":"POST","path":"/api/records","aud":"resource-a","roles":["reader","editor"],"decision":"DENY","reason":"MFA_REQUIRED","jit":false}
--> HTTP 403

### 4. ana con MFA crea un registro: PERMITIDO
{"ts":"2026-12-30T17:41:33.779Z","svc":"resource-a","sub":"ana","jti":"41fdcf5f-96d2-4af6-967a-f2f625cbb5ba","resource":"records","operation":"create","method":"POST","path":"/api/records","aud":"resource-a","roles":["reader","editor"],"decision":"ALLOW","reason":"OK","jit":false}
--> HTTP 201

### 5. ana intenta borrar sin elevación: RECHAZADO (no tiene rol records-admin)
{"ts":"2026-12-30T17:41:33.782Z","svc":"resource-a","sub":"ana","jti":"41fdcf5f-96d2-4af6-967a-f2f625cbb5ba","resource":"records","operation":"delete","method":"DELETE","path":"/api/records/r1","aud":"resource-a","roles":["reader","editor"],"decision":"DENY","reason":"ROLE_NOT_ALLOWED","jit":false}
--> HTTP 403

### 6. ana solicita elevación JIT con justificación y MFA
{"ts":"2026-12-30T17:41:33.785Z","svc":"auth-service","event":"elevate","result":"ALLOW","sub":"ana","role":"data-exporter","ttl":900,"justification":"Exportación para auditoría trimestral, ticket QA-204"}
--> HTTP 200 (expires_in=900s, rol elevado=data-exporter)

### 7. ana exporta con token JIT DENTRO de la ventana horaria: PERMITIDO
{"ts":"2026-12-30T17:41:33.788Z","svc":"resource-a","sub":"ana","jti":"ef2260d3-942e-4982-be09-235016cdf7e9","resource":"exports","operation":"read","method":"GET","path":"/api/exports/records","aud":"resource-a","roles":["reader","editor","data-exporter"],"decision":"ALLOW","reason":"OK","jit":true,"attr":{"elevated_role":"data-exporter"}}
--> HTTP 200

### 8. ana exporta con el MISMO token FUERA de la ventana horaria: RECHAZADO por ABAC
{"ts":"2026-12-30T17:41:33.790Z","svc":"resource-a","sub":"ana","jti":"ef2260d3-942e-4982-be09-235016cdf7e9","resource":"exports","operation":"read","method":"GET","path":"/api/exports/records","aud":"resource-a","roles":["reader","editor","data-exporter"],"decision":"DENY","reason":"OUTSIDE_TIME_WINDOW","jit":true}
--> HTTP 403

### 9. luis pide elevación sin ser elegible
{"ts":"2026-12-30T17:41:33.792Z","svc":"auth-service","event":"elevate","result":"DENY","reason":"NOT_ELIGIBLE","sub":"luis"}
--> HTTP 403
```

Cómo leer los motivos: `ROLE_NOT_ALLOWED` es RBAC; `MFA_REQUIRED`, `OUTSIDE_TIME_WINDOW`, `NOT_OWNER` y `DEPARTMENT_MISMATCH` son ABAC. El log guarda `sub`, `jti`, recurso, operación, decisión y motivo, pero **nunca el token**.

## Manual de pruebas contextuales (curl)

Con los tres servicios levantados como en "Cómo ejecutarlo" (paso 3) y definidos `DEMO_PASSWORD` y `MFA_SIMULATION_CODE` en tu `.env`:

```bash
login() { curl -s -X POST localhost:4000/login -H 'content-type: application/json' \
  -d "{\"username\":\"$1\",\"password\":\"$DEMO_PASSWORD\",\"audience\":\"resource-a\"$2}" \
  | node -pe 'JSON.parse(require("fs").readFileSync(0)).access_token'; }

LUIS=$(login luis)                                  # solo lectura
ANA=$(login ana)                                    # sin MFA
ANA_MFA=$(login ana ",\"mfa_code\":\"$MFA_SIMULATION_CODE\"")

curl -i localhost:4001/api/records -H "Authorization: Bearer $LUIS"                  # 200 (solo depto qa)
curl -i -X POST localhost:4001/api/records -H "Authorization: Bearer $LUIS" \
  -H 'content-type: application/json' -d '{"title":"x"}'                            # 403 ROLE_NOT_ALLOWED
curl -i -X POST localhost:4001/api/records -H "Authorization: Bearer $ANA" \
  -H 'content-type: application/json' -d '{"title":"x"}'                            # 403 MFA_REQUIRED
curl -i -X DELETE localhost:4001/api/records/r1 -H "Authorization: Bearer $ANA_MFA"  # 403 ROLE_NOT_ALLOWED

# Elevación JIT (justificación y MFA simulado)
JIT=$(curl -s -X POST localhost:4000/auth/elevate -H "Authorization: Bearer $ANA" \
  -H 'content-type: application/json' \
  -d "{\"role\":\"records-admin\",\"justification\":\"Borrado autorizado por ticket QA-123\",\"mfa_code\":\"$MFA_SIMULATION_CODE\"}" \
  | node -pe 'JSON.parse(require("fs").readFileSync(0)).access_token')
curl -i -X DELETE localhost:4001/api/records/r1 -H "Authorization: Bearer $JIT"      # 204

# Intento de falsificar roles desde el cliente: se ignora
curl -i -X POST localhost:4001/api/records -H "Authorization: Bearer $LUIS" \
  -H 'x-roles: editor,records-admin' -H 'content-type: application/json' \
  -d '{"title":"x","roles":["editor"]}'                                              # 403 ROLE_NOT_ALLOWED
```

## Qué se probó en este checkpoint y qué no

- 21 pruebas nuevas, todas en verde: roles y atributos dentro del token, RBAC, ABAC de departamento, MFA, dueño y ventana horaria, roles forjados en body/query/headers, token alterado, borrado y exportación sin elevación, elegibilidad, justificación y MFA de la elevación, tope de 15 minutos, expiración con reloj adelantado, imposibilidad de re-elevar, audiencia del token elevado, contenido del log, inyección de líneas de log, política sin comodines y arranque seguro.
- La **ventana horaria** y el **reloj** se prueban con zona horaria y reloj simulados; no se probó con relojes reales a distintas horas.
- Los atributos de **IP** no están implementados: el ABAC cubre MFA, tiempo, departamento y dueño.
- El MFA es **simulado** (un código compartido por variable de entorno); en un sistema real sería un segundo factor de verdad.
- Pendiente para el Checkpoint 4: sacar los secretos del disco (Doppler) y credenciales dinámicas de base de datos (Vault).

## Uso de IA

Este repositorio se desarrolló con asistencia de IA (Claude). El código se ejecutó y las pruebas se corrieron antes de entregarlo;
las decisiones de diseño (algoritmo, claims, whitelist) están justificadas arriba para poder defenderlas.
