# zero-trust-backend: identidad asimétrica, autorización contextual JIT y secretos dinámicos

Backend de referencia Zero-Trust que se construye por checkpoints sobre este mismo repositorio.

- **Checkpoint 2 (hecho): identidad.** **Verificación explícita de identidad** con JWT firmados con clave privada.
- **Checkpoint 3 (hecho): autorización.** RBAC + ABAC con roles mínimos y **elevación Just-In-Time** de 15 minutos. Ver la sección [Checkpoint 3](#checkpoint-3-autorización-rbacabac-y-elevación-jit).
- **Checkpoint 4 (este estado): secretos dinámicos.** Credenciales efímeras de base de datos con **HashiCorp Vault** y secretos de configuración con **Doppler**. Ver [Checkpoint 4](#checkpoint-4-secretos-dinámicos-con-vault-y-doppler).

La base del Checkpoint 2:  Quien emite el token (`auth-service`) es el único que posee el secreto
de firma; quien lo recibe (`resource-service`) solo necesita la clave pública para comprobar que es auténtico.

Responde al diagnóstico del Checkpoint 1: los riesgos **R2** (endpoint público sin identidad) y **R3** (secretos
estáticos compartidos) se atacan acá con identidad verificable por servicio; **R1** (separar la clave de consulta
de la de ingesta) queda como primera tarea del siguiente paso.

## Estructura

```
auth-service/      Emisor: login, elevación JIT y firma del JWT con la clave privada (que llega por entorno)
resource-service/  Validador JWT + RBAC/ABAC; src/secrets/ = capa de abstracción de secretos y pool con leases de Vault
infra/             docker-compose.yml (PostgreSQL + Vault), setup-vault.sh y los SQL/política de Vault
.github/workflows/ deploy.yml: pipeline que inyecta secretos con el CLI de Doppler
config/            Variables NO secretas de cada servicio y users.json (roles y departamentos de demo)
scripts/           generate-keys.mjs, demos (demo, demo-authz, demo-secrets), print-matrix.mjs y verify-signing-key.mjs
test/              61 pruebas: identidad, autorización y secretos (12 usan PostgreSQL real, ver Checkpoint 4)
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

**1. Prueba rápida (sin configurar nada).** Levanta emisor y dos servicios con claves efímeras generadas en memoria,
usa una contraseña aleatoria y muestra qué se acepta y qué se rechaza:

```bash
npm run demo
```

**2. Pruebas automáticas** (61 casos con PostgreSQL de prueba; 49 sin él; generan sus propias claves, contraseña y código MFA temporales):

```bash
npm test
```

**3. Los tres servicios por separado.** *(Desde el Checkpoint 4 el resource-service exige Vault y PostgreSQL: seguí primero la sección "Puesta en marcha" del Checkpoint 4, que incluye `npm run keys`.)* Copiá `.env.example` a `.env` y completá `DEMO_PASSWORD` y `MFA_SIMULATION_CODE` con valores tuyos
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

## Sobre las claves

Hasta el Checkpoint 3 el repositorio incluía un par PEM de **prueba** en `keys/`. **Desde el Checkpoint 4 ese directorio ya no existe**: el árbol de trabajo no contiene ningún PEM (`.gitignore` bloquea `*.pem`, `.keys/` y `.env*`).
La clave privada llega por entorno (`PRIVATE_KEY_PEM`) y, solo para desarrollo local, `npm run keys` genera un par en `.keys/`.
Los commits de los Checkpoints 2 y 3 todavía contienen esas claves de prueba en el historial (ver los límites del Checkpoint 4).
Antes de cada commit conviene revisar con `git status` que no se cuele un `.env`.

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
        U->>R: GET /api/db/whoami (el mismo token JIT)
        Note over R: Firma, iss, aud, exp, RBAC (records-admin), ABAC (mfa, jit)<br/>Luego consulta PostgreSQL con su credencial efímera de Vault
        R-->>U: 200 {db_user: v-token-backend-s-..., lease_expires_in_s}
    else alguna condición falla
        I-->>U: 400/403 con motivo (se registra DENY)
    end
    Note over U,R: A los 15 minutos el token vence solo: el siguiente pedido recibe 401 TOKEN_EXPIRED
```

## Evidencia de logs de validación

Salida real de `npm run demo:authz`, corrida el 30/12/2026. Cada línea es un evento JSON de auditoría (la contraseña y el código MFA son aleatorios por corrida y no aparecen). Se ven un acceso **permitido con el rol adecuado** (casos 1, 4 y 7) y accesos **rechazados por una condición ABAC no cumplida** (casos 3 y 8).

> Aclaración: para no depender de la hora en que se corre, la demo usa dos instancias del resource-service con una zona horaria simulada: una donde "ahora" son las 12:00 y otra donde son las 03:00. Por eso el caso 7 cae dentro de la ventana 09:00-18:00 y el 8 fuera.

```text
{"ts":"2026-12-30T19:24:13.984Z","svc":"auth-service","event":"login","result":"ALLOW","sub":"luis","roles":["reader"],"mfa":true}
{"ts":"2026-12-30T19:24:13.999Z","svc":"auth-service","event":"login","result":"ALLOW","sub":"ana","roles":["reader","editor"],"mfa":false}
{"ts":"2026-12-30T19:24:14.003Z","svc":"auth-service","event":"login","result":"ALLOW","sub":"ana","roles":["reader","editor"],"mfa":true}

### 1. luis (reader) lee registros de su departamento: PERMITIDO
{"ts":"2026-12-30T19:24:14.012Z","svc":"resource-a","sub":"luis","jti":"1b7f8c5e-a30c-4090-b519-4cb94cfc1f3c","resource":"records","operation":"read","method":"GET","path":"/api/records","aud":"resource-a","roles":["reader"],"decision":"ALLOW","reason":"OK","jit":false}
--> HTTP 200

### 2. luis (reader) intenta crear: RECHAZADO por RBAC (rol)
{"ts":"2026-12-30T19:24:14.016Z","svc":"resource-a","sub":"luis","jti":"1b7f8c5e-a30c-4090-b519-4cb94cfc1f3c","resource":"records","operation":"create","method":"POST","path":"/api/records","aud":"resource-a","roles":["reader"],"decision":"DENY","reason":"ROLE_NOT_ALLOWED","jit":false}
--> HTTP 403

### 3. ana sin MFA intenta crear: RECHAZADO por ABAC (attr.mfa=false)
{"ts":"2026-12-30T19:24:14.019Z","svc":"resource-a","sub":"ana","jti":"9c36075a-edf7-4254-8086-e962572e1d4a","resource":"records","operation":"create","method":"POST","path":"/api/records","aud":"resource-a","roles":["reader","editor"],"decision":"DENY","reason":"MFA_REQUIRED","jit":false}
--> HTTP 403

### 4. ana con MFA crea un registro: PERMITIDO
{"ts":"2026-12-30T19:24:14.022Z","svc":"resource-a","sub":"ana","jti":"6b998c32-250a-4e0f-8164-c6b427e55892","resource":"records","operation":"create","method":"POST","path":"/api/records","aud":"resource-a","roles":["reader","editor"],"decision":"ALLOW","reason":"OK","jit":false}
--> HTTP 201

### 5. ana intenta borrar sin elevación: RECHAZADO (no tiene rol records-admin)
{"ts":"2026-12-30T19:24:14.023Z","svc":"resource-a","sub":"ana","jti":"6b998c32-250a-4e0f-8164-c6b427e55892","resource":"records","operation":"delete","method":"DELETE","path":"/api/records/r1","aud":"resource-a","roles":["reader","editor"],"decision":"DENY","reason":"ROLE_NOT_ALLOWED","jit":false}
--> HTTP 403

### 6. ana solicita elevación JIT con justificación y MFA
{"ts":"2026-12-30T19:24:14.032Z","svc":"auth-service","event":"elevate","result":"ALLOW","sub":"ana","role":"data-exporter","ttl":900,"justification":"Exportación para auditoría trimestral, ticket QA-204"}
--> HTTP 200 (expires_in=900s, rol elevado=data-exporter)

### 7. ana exporta con token JIT DENTRO de la ventana horaria: PERMITIDO
{"ts":"2026-12-30T19:24:14.035Z","svc":"resource-a","sub":"ana","jti":"b69a78d0-fdbb-491f-99ba-f5ef1a50131b","resource":"exports","operation":"read","method":"GET","path":"/api/exports/records","aud":"resource-a","roles":["reader","editor","data-exporter"],"decision":"ALLOW","reason":"OK","jit":true,"attr":{"elevated_role":"data-exporter"}}
--> HTTP 200

### 8. ana exporta con el MISMO token FUERA de la ventana horaria: RECHAZADO por ABAC
{"ts":"2026-12-30T19:24:14.038Z","svc":"resource-a","sub":"ana","jti":"b69a78d0-fdbb-491f-99ba-f5ef1a50131b","resource":"exports","operation":"read","method":"GET","path":"/api/exports/records","aud":"resource-a","roles":["reader","editor","data-exporter"],"decision":"DENY","reason":"OUTSIDE_TIME_WINDOW","jit":true}
--> HTTP 403

### 9. luis pide elevación sin ser elegible
{"ts":"2026-12-30T19:24:14.041Z","svc":"auth-service","event":"elevate","result":"DENY","reason":"NOT_ELIGIBLE","sub":"luis"}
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
- Lo que estaba pendiente (secretos fuera del disco y credenciales dinámicas) se resolvió en el Checkpoint 4.

---

# Checkpoint 4: secretos dinámicos con Vault y Doppler

Hasta el Checkpoint 3 el backend dependía de configuraciones locales y de un par de claves PEM versionado. Este checkpoint elimina las credenciales estáticas:
la **clave privada de firma** llega por entorno desde **Doppler** (en memoria) y las **credenciales de la base de datos** son **efímeras**, las crea **HashiCorp Vault** a pedido y se borran solas.

## Evolución respecto del Módulo 3

| Área | Checkpoint 3 | Checkpoint 4 (qué se agregó o cambió) |
|---|---|---|
| Clave privada de firma | PEM de prueba versionado en `keys/` | **Eliminado `keys/`.** La clave llega por entorno (`PRIVATE_KEY_PEM`, inyectada por Doppler). En local se genera en `.keys/` (ignorada por Git) con `npm run keys` |
| Clave pública | `PUBLIC_KEY_PATH` | `PUBLIC_KEY_PEM` o `PUBLIC_KEY_PATH`, siempre por variable de entorno; definir las dos o ninguna es un error |
| Base de datos | Almacén en memoria | `infra/` con PostgreSQL y Vault, usuarios efímeros por Database Secrets Engine, `resource-service/src/secrets/` |
| Arranque | Siempre arrancaba | **Fail-closed:** si Vault no entrega credenciales, el proceso termina; `/api` responde 503 sin credenciales válidas |
| Autorización | 4 roles, 2 acciones críticas | Se suma `db.inspect` (`GET /api/db/whoami`): solo `records-admin` **elevado por JIT** con MFA, y usa la conexión efímera (el token JIT ahora llega hasta la base) |
| Pipeline | no existía | `.github/workflows/deploy.yml` con el CLI de Doppler |
| Pruebas | 38 | 61 (23 nuevas; 12 de ellas con PostgreSQL real) |

## Diagrama de flujo de secretos

```mermaid
flowchart LR
    subgraph CI["CI/CD (GitHub Actions)"]
        GH["deploy.yml"] -- "DOPPLER_TOKEN (solo lectura, solo este paso)" --> DCLI["doppler run --"]
    end
    DOP[("Doppler<br/>variables ESTÁTICAS:<br/>PRIVATE_KEY_PEM, VAULT_TOKEN,<br/>VAULT_ADDR, DB_HOST, TOKEN_ISSUER...")]
    DOP -- "se inyectan en memoria<br/>(entorno del proceso)" --> DCLI
    DCLI --> AUTH["auth-service<br/>firma JWT (ES256)"]
    DCLI --> RES["resource-service<br/>valida JWT + RBAC/ABAC"]

    C(["Cliente"]) -- "1. login + elevación JIT" --> AUTH
    AUTH -- "2. JWT firmado" --> C
    C -- "3. Bearer JWT" --> RES

    subgraph INFRA["infra/ (docker compose)"]
        V["HashiCorp Vault<br/>Database Secrets Engine<br/>rol backend-service-role<br/>TTL 5 min / Max TTL 30 min"]
        PG[("PostgreSQL")]
    end
    RES -- "4. GET database/creds/backend-service-role<br/>(VAULT_TOKEN con política mínima)" --> V
    V -- "5. CREATE ROLE temporal (creation.sql)<br/>y DROP al vencer o revocar" --> PG
    V -- "6. usuario + clave + lease_id (TTL 5 min)" --> RES
    RES -- "7. pool con el usuario temporal" --> PG
```

Lectura del diagrama: **Doppler** entrega lo que es estático (la clave de firma, el token de acceso a Vault, las direcciones). **Vault** entrega lo que debe vivir poco (el usuario y la clave de la base). Ninguna de las dos cosas está en el repositorio.

## Quién guarda qué

| Dato | Dónde vive | Ciclo de vida |
|---|---|---|
| Clave privada de firma JWT | Doppler → entorno del proceso `auth-service` | Rotación manual en Doppler (ver límites) |
| Clave pública | Variable de entorno de cada resource-service | Pública, no es secreto |
| `VAULT_TOKEN` del backend | Doppler (en local: `infra/.env.runtime`, ignorado por Git) | Token periódico de 24 h con política mínima (no es el root) |
| Usuario y clave de la base | **Solo Vault y la memoria del proceso** | **5 min** (máx. 30), se renuevan solos |
| Clave de `vault_admin` (la que usa Vault para crear usuarios) | Solo Vault (se rota al configurarlo) | `setup-vault.sh` la cambia: ni `infra/.env` sirve después |
| Clave del superusuario `postgres` y token root de Vault de desarrollo | `infra/.env` local (ignorado por Git, valores aleatorios) | Solo entorno de desarrollo |

## Infraestructura (`infra/`)

| Archivo | Para qué sirve |
|---|---|
| `docker-compose.yml` | PostgreSQL 16 y Vault 1.17 en modo desarrollo, ambos solo en `127.0.0.1`. Toda contraseña viene de `infra/.env` y compose **falla** si falta alguna (`${VAR:?}`) |
| `postgres/init.sql` y `init.sh` | Esquema, el rol grupo `app_rw` (solo `SELECT/INSERT/UPDATE/DELETE`) y `vault_admin` (`CREATEROLE`, sin superusuario) |
| `vault/creation.sql` | `creation_statements`: crea el usuario temporal con `VALID UNTIL` y le da `app_rw` |
| `vault/revocation.sql` | `revocation_statements`: corta sus sesiones y lo borra |
| `vault/backend-policy.hcl` | Política del backend: leer **solo** `database/creds/backend-service-role` y revocar/renovar leases |
| `setup-vault.sh` | Habilita el motor, configura la conexión, rota la clave de `vault_admin`, crea el rol (**`default_ttl=5m`, `max_ttl=30m`**), la política y el token del backend |

**Mínimo privilegio en la base.** El usuario efímero se crea `NOSUPERUSER NOCREATEDB NOCREATEROLE` y solo pertenece a `app_rw`. Una prueba automática con PostgreSQL real comprueba que **no puede** `CREATE ROLE`, `DROP DATABASE`, `CREATE TABLE`, `DROP TABLE`, `ALTER TABLE`, `CREATE EXTENSION` ni leer `pg_authid`.

**TTL y Max TTL.** El TTL (5 min) es la vida de cada credencial. El Max TTL (30 min) es el tope absoluto aunque alguien intente renovarla: sin él, un cliente podría renovar para siempre y la credencial nunca rotaría. El backend no renueva: al 80 % del TTL **pide una credencial nueva**, así que ningún par de credenciales vive más de 5 minutos.

## Puesta en marcha (Docker Compose)

Requisitos: Docker Desktop corriendo, Node 22.9 o superior y Git Bash. Todo se ejecuta desde la raíz del repo.

```bash
# 1. Dependencias y claves de prueba locales (la carpeta .keys/ no se versiona)
npm install
npm run keys

# 2. Secretos locales de infraestructura: se generan al azar y se guardan en infra/.env (ignorado por Git)
printf 'POSTGRES_ADMIN_PASSWORD=%s\nVAULT_DB_PASSWORD=%s\nVAULT_DEV_ROOT_TOKEN=%s\n' \
  "$(openssl rand -hex 16)" "$(openssl rand -hex 16)" "$(openssl rand -hex 16)" > infra/.env

# 3. Levantar PostgreSQL y Vault
docker compose -f infra/docker-compose.yml up -d

# 4. Aprovisionar Vault (motor de base de datos, rol de 5 min / 30 min, política y token del backend)
bash infra/setup-vault.sh
```

El paso 4 imprime el rol configurado (`default_ttl 5m`, `max_ttl 30m`) y deja el token del backend en `infra/.env.runtime` sin mostrarlo.
Vault en modo desarrollo guarda todo **en memoria**: si reiniciás su contenedor hay que volver a correr el paso 4.

Después, el emisor y el resource-service (en dos terminales; completá antes `.env` con `DEMO_PASSWORD` y `MFA_SIMULATION_CODE`, como en el Checkpoint 3):

```bash
npm run start:auth          # http://localhost:4000
npm run start:resource-a    # http://localhost:4001  (pide su credencial a Vault antes de escuchar)
```

Si Vault o la base no responden, `start:resource-a` termina con `startup.aborted`: **no arranca**.

## Capa de abstracción de secretos (`resource-service/src/secrets/`)

```
secrets-provider.js   Interfaz: getDatabaseCredentials() y revokeLease(). Es lo único que conoce el resto del backend
vault-provider.js     Adaptador de Vault (API HTTP). Valida la respuesta, exige https fuera de localhost, nunca registra clave ni token
db-manager.js         Pool de PostgreSQL con rotación proactiva, recuperación reactiva y fail-closed
```

Cambiar de Vault a otra fuente (otro gestor de secretos, o un sidecar que escribe un volumen) significa escribir **otro adaptador** con esos dos métodos: no se toca el pool, la autorización ni los endpoints.

| Situación | Qué hace el backend |
|---|---|
| Arranque | Pide credenciales, abre el pool y prueba `SELECT current_user`. Si algo falla, **el proceso no arranca** |
| Al 80 % del TTL | Pide un par nuevo, arma un pool nuevo, lo intercambia, **recién entonces** cierra el viejo y revoca su lease (sin cortes) |
| Lease revocado a mano o vencido (la consulta falla con `28P01`, `28000` o `57P01`) | Re-solicita credenciales, reconstruye el pool y **reintenta la consulta una vez**. Varias consultas fallidas a la vez disparan una sola solicitud |
| Vault no responde durante la rotación | Reintenta con espera creciente mientras el lease actual siga vigente. **No se extiende más allá del vencimiento** |
| Venció el lease y Vault sigue caído | **Cierra el pool** y responde `503` en todo `/api`. Nunca usa credenciales por defecto ni variables vacías. Sigue intentando y se recupera sola cuando Vault vuelve |
| Cierre del proceso (`SIGTERM`/`SIGINT`) | Cierra el pool y **revoca el lease**: no quedan usuarios temporales vivos |

`/health` indica que el proceso vive; `/ready` devuelve 503 mientras no haya credenciales válidas.

## Pipeline con Doppler (`.github/workflows/deploy.yml`)

- Permisos del workflow: solo `contents: read`.
- Job `test`: corre `npm test` incluyendo la integración, con un PostgreSQL efímero cuya clave se genera al azar en esa corrida y se enmascara.
- Job `deploy` (solo en `main` y si la variable del repo `DOPPLER_ENABLED` vale `true`): instala el CLI (`dopplerhq/cli-action`) y ejecuta `doppler run -- node scripts/verify-signing-key.mjs`. Doppler inyecta `PRIVATE_KEY_PEM` **en el entorno del proceso hijo**: no se escribe en disco, no pasa por `GITHUB_ENV` ni `GITHUB_OUTPUT` y el script imprime solo la **huella de la clave pública**.
- `DOPPLER_TOKEN` (un *service token* de solo lectura, limitado a un proyecto y configuración) se declara como variable **de cada paso** que lo usa, no del job.
- Paso final con `if: always()`: borra los residuos del CLI (`~/.doppler`) aunque algo falle.
- Los pasos no ejecutan `env`, `printenv` ni `set -x`.
- Agnóstico del proveedor: el código solo lee variables de entorno (`process.env`). Si se cambia Doppler por otro orquestador, el código de negocio no cambia.

Configuración que hay que hacer en tu cuenta de Doppler (el workflow no la hace): crear un proyecto con una configuración (por ejemplo `prd`), cargar `PRIVATE_KEY_PEM` y el resto de las variables, generar un *service token* de solo lectura para esa configuración, guardarlo como secreto de repositorio `DOPPLER_TOKEN` y crear la variable de repositorio `DOPPLER_ENABLED=true`. Para correr local con Doppler: `doppler login`, `doppler setup` y `npm run start:auth:doppler` / `npm run start:resource:doppler`.

## Evidencia de rotación y expiración

Salida real de `npm run demo:secrets` (30/12/2026). **Aclaración importante:** en esta corrida la **base de datos es PostgreSQL 16 real**, pero **Vault es un simulador** (`test/helpers/mock-vault.js`) que habla la misma API HTTP (`/v1/database/creds/...`, `/v1/sys/leases/revoke`), ejecuta contra PostgreSQL los **mismos** `creation.sql` y `revocation.sql` del repo y revoca cada lease al vencer su TTL. Para poder observarlo, el TTL se acortó a **6 segundos** (el rol real usa 5 minutos) y se rota a la mitad. Las líneas con `svc: vault(simulado)` las escribe el simulador; las de `svc: backend` son los logs reales del backend. Se omiten líneas repetidas (marcado con `[...]`) y las claves nunca se imprimen.

```text
### 1. Arranque: el backend pide credenciales a Vault y conecta a PostgreSQL con el usuario temporal
+  0.2s {"svc":"backend","event":"vault.creds.requested","role":"backend-service-role"}
+  0.2s {"svc":"vault(simulado)","event":"mock-vault.creds.issued","lease_id":"database/creds/backend-service-role/6bfbbf4f293365a6","username":"v-token-backend-s-7427504d-1798658639","ttl_s":6}
+  0.2s {"svc":"backend","event":"vault.creds.received","username":"v-token-backend-s-7427504d-1798658639","lease_id":"database/creds/backend-service-role/6bfbbf4f293365a6","lease_duration_s":6}
+  0.3s {"svc":"backend","event":"db.connect.ok","db_user":"v-token-backend-s-7427504d-1798658639","lease_id":"database/creds/backend-service-role/6bfbbf4f293365a6","lease_duration_s":6}
+  0.3s {"svc":"backend","event":"rotation.scheduled","db_user":"v-token-backend-s-7427504d-1798658639","in_s":3}
+  0.3s consulta inicial: OK  usuario=v-token-backend-s-7427504d-1798658639
   [... líneas omitidas: consultas repetidas y eventos equivalentes ...]
### 2. TTL corto (6 s en la demo; 5 min en el rol real). El backend rota ANTES de que venza, sin cortar consultas
+  1.0s consulta #1: OK  usuario=v-token-backend-s-7427504d-1798658639
   [... líneas omitidas: consultas repetidas y eventos equivalentes ...]
+  3.1s consulta #4: OK  usuario=v-token-backend-s-7427504d-1798658639
+  3.3s {"svc":"backend","event":"rotation.start","reason":"lease-near-expiry"}
+  3.3s {"svc":"backend","event":"vault.creds.requested","role":"backend-service-role"}
+  3.3s {"svc":"vault(simulado)","event":"mock-vault.creds.issued","lease_id":"database/creds/backend-service-role/897a068da4627d86","username":"v-token-backend-s-ed99b362-1798658642","ttl_s":6}
+  3.3s {"svc":"backend","event":"vault.creds.received","username":"v-token-backend-s-ed99b362-1798658642","lease_id":"database/creds/backend-service-role/897a068da4627d86","lease_duration_s":6}
+  3.3s {"svc":"backend","event":"db.connect.ok","db_user":"v-token-backend-s-ed99b362-1798658642","lease_id":"database/creds/backend-service-role/897a068da4627d86","lease_duration_s":6}
+  3.3s {"svc":"backend","event":"rotation.scheduled","db_user":"v-token-backend-s-ed99b362-1798658642","in_s":3}
+  3.3s {"svc":"backend","event":"rotation.done","reason":"lease-near-expiry","db_user":"v-token-backend-s-ed99b362-1798658642","previous_user":"v-token-backend-s-7427504d-1798658639"}
+  3.3s {"svc":"vault(simulado)","event":"mock-vault.lease.revoked","lease_id":"database/creds/backend-service-role/6bfbbf4f293365a6","username":"v-token-backend-s-7427504d-1798658639"}
+  3.3s {"svc":"backend","event":"vault.lease.revoked","lease_id":"database/creds/backend-service-role/6bfbbf4f293365a6"}
+  3.3s {"svc":"backend","event":"db.pool.retired","db_user":"v-token-backend-s-7427504d-1798658639","why":"rotated"}
+  3.8s consulta #5: OK  usuario=v-token-backend-s-ed99b362-1798658642
   [... líneas omitidas: consultas repetidas y eventos equivalentes ...]
### 3. Un administrador revoca el lease a mano en Vault (el usuario se borra y se cortan sus sesiones)
+  6.6s {"svc":"backend","event":"db.pool.idle_error","user":"v-token-backend-s-1746714c-1798658645","code":"57P01"}
+  6.6s {"svc":"vault(simulado)","event":"mock-vault.lease.revoked","lease_id":"database/creds/backend-service-role/927061a99a8c6a93","username":"v-token-backend-s-1746714c-1798658645"}
+  6.6s {"svc":"backend","event":"db.auth_failure","db_user":"v-token-backend-s-1746714c-1798658645","code":"28P01"}
+  6.6s {"svc":"backend","event":"rotation.start","reason":"auth-failure"}
+  6.6s {"svc":"backend","event":"vault.creds.requested","role":"backend-service-role"}
+  6.6s {"svc":"vault(simulado)","event":"mock-vault.creds.issued","lease_id":"database/creds/backend-service-role/7c7db376310c9422","username":"v-token-backend-s-9b61a264-1798658645","ttl_s":6}
+  6.6s {"svc":"backend","event":"vault.creds.received","username":"v-token-backend-s-9b61a264-1798658645","lease_id":"database/creds/backend-service-role/7c7db376310c9422","lease_duration_s":6}
+  6.6s {"svc":"backend","event":"db.connect.ok","db_user":"v-token-backend-s-9b61a264-1798658645","lease_id":"database/creds/backend-service-role/7c7db376310c9422","lease_duration_s":6}
+  6.6s {"svc":"backend","event":"rotation.scheduled","db_user":"v-token-backend-s-9b61a264-1798658645","in_s":3}
+  6.6s {"svc":"backend","event":"rotation.done","reason":"auth-failure","db_user":"v-token-backend-s-9b61a264-1798658645","previous_user":"v-token-backend-s-1746714c-1798658645"}
+  6.6s consulta justo después de la revocación (se recupera sola): OK  usuario=v-token-backend-s-9b61a264-1798658645
+  6.6s {"svc":"backend","event":"vault.lease.revoked","lease_id":"database/creds/backend-service-role/927061a99a8c6a93"}
+  6.6s {"svc":"backend","event":"db.pool.retired","db_user":"v-token-backend-s-1746714c-1798658645","why":"rotated"}
   [... líneas omitidas: consultas repetidas y eventos equivalentes ...]
### 4. Vault se cae: al vencer el lease el backend CIERRA el acceso (fail-closed), sin credenciales por defecto
+  9.6s {"svc":"backend","event":"rotation.start","reason":"lease-near-expiry"}
+  9.6s {"svc":"backend","event":"vault.creds.requested","role":"backend-service-role"}
+  9.6s {"svc":"backend","event":"rotation.failed","reason":"lease-near-expiry","error":"No se pudo contactar a Vault (TypeError)"}
+ 10.1s {"svc":"backend","event":"rotation.start","reason":"retry"}
+ 10.1s {"svc":"backend","event":"vault.creds.requested","role":"backend-service-role"}
+ 10.1s {"svc":"backend","event":"rotation.failed","reason":"retry","error":"No se pudo contactar a Vault (TypeError)"}
+ 11.1s {"svc":"backend","event":"rotation.start","reason":"retry"}
+ 11.1s {"svc":"backend","event":"vault.creds.requested","role":"backend-service-role"}
+ 11.1s {"svc":"backend","event":"rotation.failed","reason":"retry","error":"No se pudo contactar a Vault (TypeError)"}
+ 12.6s {"svc":"backend","event":"db.pool.idle_error","user":"v-token-backend-s-9b61a264-1798658645","code":"57P01"}
+ 12.6s {"svc":"vault(simulado)","event":"mock-vault.lease.revoked","lease_id":"database/creds/backend-service-role/7c7db376310c9422","username":"v-token-backend-s-9b61a264-1798658645"}
+ 12.6s {"svc":"backend","event":"rotation.start","reason":"retry"}
+ 12.6s {"svc":"backend","event":"vault.creds.requested","role":"backend-service-role"}
+ 12.6s {"svc":"backend","event":"rotation.failed","reason":"retry","error":"No se pudo contactar a Vault (TypeError)"}
+ 12.6s {"svc":"backend","event":"fail_closed","why":"no se pudo renovar y el lease venció (retry)"}
+ 13.1s consulta con Vault caído: 503 (fail-closed)  Base de datos no disponible: no hay credenciales válidas
   [... líneas omitidas: consultas repetidas y eventos equivalentes ...]
### 5. Vuelve Vault: el backend se restablece solo, sin reiniciar el proceso
+ 14.6s {"svc":"backend","event":"rotation.start","reason":"recovery"}
+ 14.6s {"svc":"backend","event":"vault.creds.requested","role":"backend-service-role"}
+ 14.7s {"svc":"vault(simulado)","event":"mock-vault.creds.issued","lease_id":"database/creds/backend-service-role/12a8dca12b0850dd","username":"v-token-backend-s-00694a6d-1798658653","ttl_s":6}
+ 14.7s {"svc":"backend","event":"vault.creds.received","username":"v-token-backend-s-00694a6d-1798658653","lease_id":"database/creds/backend-service-role/12a8dca12b0850dd","lease_duration_s":6}
+ 14.7s {"svc":"backend","event":"db.connect.ok","db_user":"v-token-backend-s-00694a6d-1798658653","lease_id":"database/creds/backend-service-role/12a8dca12b0850dd","lease_duration_s":6}
+ 14.7s {"svc":"backend","event":"rotation.scheduled","db_user":"v-token-backend-s-00694a6d-1798658653","in_s":3}
+ 14.7s {"svc":"backend","event":"rotation.done","reason":"recovery","db_user":"v-token-backend-s-00694a6d-1798658653","previous_user":null}
+ 14.7s consulta con Vault de vuelta: OK  usuario=v-token-backend-s-00694a6d-1798658653
```

Qué demuestra, en orden: **(1)** el backend solicita y recibe una credencial temporal y conecta con ese usuario; **(2)** antes de que venza, pide otra y el usuario cambia sin que falle ninguna consulta, el viejo se retira y su lease se revoca; **(3)** ante una revocación manual (`db.auth_failure`, código `28P01`) re-solicita y la consulta responde bien; **(4)** con Vault caído y el lease vencido pasa a `fail_closed` y responde 503; **(5)** al volver Vault se recupera sola.

Para reproducir esta misma demo contra tu Vault real: `npm run demo:secrets:live` (con la infraestructura levantada, como arriba). Para la versión simulada: `TEST_PG_ADMIN_URL=postgres://usuario:clave@host:5432/postgres npm run demo:secrets`.

## Prueba manual con Vault real

Con todo levantado (pasos de "Puesta en marcha"), `$JIT` es un token de elevación como en el manual del Checkpoint 3 (`records-admin`):

```bash
curl -s localhost:4001/api/db/whoami -H "Authorization: Bearer $JIT"          # 200 con db_user = v-token-backend-s-...
curl -s localhost:4001/api/db/whoami -H "Authorization: Bearer $ANA_MFA"      # 403: sin elevación

# Un administrador revoca TODOS los leases del rol (cargá antes el token root de desarrollo desde infra/.env)
set -a; . infra/.env; set +a
docker compose -f infra/docker-compose.yml exec -e VAULT_ADDR=http://127.0.0.1:8200 -e VAULT_TOKEN="$VAULT_DEV_ROOT_TOKEN" \
  vault vault lease revoke -prefix database/creds/backend-service-role
curl -s localhost:4001/api/db/whoami -H "Authorization: Bearer $JIT"          # 200 igual, con OTRO db_user

# Vault congelado: la credencial actual sigue sirviendo hasta que vence (máx. 5 min); después, 503
docker compose -f infra/docker-compose.yml pause vault
curl -i localhost:4001/ready                                                    # 200 mientras el lease siga vigente; 503 al vencer
docker compose -f infra/docker-compose.yml unpause vault                        # el backend se recupera solo
```

## Qué se probó en este checkpoint y qué no

- **Probado (61 pruebas en verde, dos corridas seguidas):** proveedor de Vault (respuestas inválidas, https obligatorio, sin filtrar el token), fail-closed al arrancar, rotación proactiva sin ninguna consulta fallida, borrado del usuario viejo en PostgreSQL, revocación manual con recuperación, Vault caído a mitad de camino con recuperación, `stop()` revocando el lease, ausencia de claves y token en los logs, mínimo privilegio del usuario efímero, y de punta a punta por HTTP: sin token → 401, token de otra audiencia → 401, sin elevación → 403, con elevación JIT → 200, revocación con tráfico en curso → 200, base sin credenciales → 503.
- Esas pruebas de integración usan **PostgreSQL 16 real y Vault simulado**. Sin `TEST_PG_ADMIN_URL` esas 12 pruebas se omiten (las otras 49 corren siempre). Escribir el simulador permitió además encontrar y corregir un error real de mi SQL (`NOINHERIT` dejaba al usuario sin permisos).
- **No probé** contra un Vault real ni con Docker Compose (en mi entorno no hay Docker): `docker-compose.yml`, `setup-vault.sh` (`bash -n` valida la sintaxis, nada más) y el comportamiento exacto de los comandos de la CLI de Vault están **sin ejecutar**. Tampoco corrí el workflow en GitHub Actions ni usé Doppler: el job `deploy` depende de tu cuenta de Doppler. `verify-signing-key.mjs` sí se probó con una clave inyectada por entorno y sin ella (falla cerrado).
- **Límites conocidos:** el token de Vault del backend es un token periódico de 24 h que renueva Vault, pero el backend no lo renueva: en producción correspondería AppRole o autenticación por identidad de la plataforma. Vault corre en modo desarrollo (sin TLS, en memoria, token root conocido): solo para pruebas locales. `sslmode=disable` entre Vault y PostgreSQL es aceptable solo dentro de la red de compose. La clave de firma no rota sola. Las claves de prueba que ya estaban en commits anteriores (Checkpoints 2 y 3) siguen en el **historial** de Git aunque `keys/` ya no esté en el árbol; son claves de prueba que no protegen nada, y la limpieza del historial queda para la entrega final.

## Uso de IA

Este repositorio se desarrolló con asistencia de IA (Claude). El código se ejecutó y las pruebas se corrieron antes de entregarlo;
las decisiones de diseño (algoritmo, claims, whitelist) están justificadas arriba para poder defenderlas.
