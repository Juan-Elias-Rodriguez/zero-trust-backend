# zero-trust-backend: arquitectura Zero-Trust integrada

Backend de ejemplo que integra, de punta a punta, cuatro defensas: **identidad asimétrica** (JWT ES256), **autorización contextual** (RBAC + ABAC), **elevación JIT de 15 minutos** y **secretos dinámicos** (Vault para la base de datos, Doppler para la configuración). Es la entrega final del curso de Zero-Trust (Coderhouse) y consolida los Checkpoints 2, 3 y 4.

> Este README es un informe defensivo: dice qué hace cada pieza, cómo se prueba y **qué no se probó**. La sección "Qué se probó y qué no" es parte del entregable, no un apéndice.

## Índice

1. [Estructura](#estructura)
2. [Arquitectura integrada](#arquitectura-integrada)
3. [Despliegue local con Docker Compose](#despliegue-local-con-docker-compose)
4. [Manual de pruebas contextuales (curl)](#manual-de-pruebas-contextuales-curl)
5. [Matriz de roles y atributos](#matriz-de-roles-y-atributos)
6. [Evidencia de logs](#evidencia-de-logs)
7. [Cómo se defiende cada ataque](#cómo-se-defiende-cada-ataque)
8. [Configuración, Doppler y CI](#configuración-doppler-y-ci)
9. [Qué se probó y qué no](#qué-se-probó-y-qué-no)
10. [Evolución respecto de los módulos anteriores](#evolución-respecto-de-los-módulos-anteriores)
11. [Uso de IA](#uso-de-ia)

## Estructura

```
src/
  auth-service/        emisor de tokens: /login y /auth/elevate (JIT). Único que tiene la clave PRIVADA.
  resource-service/    validador y API: JWT estricto + RBAC/ABAC + secretos dinámicos. Solo tiene la clave PÚBLICA.
    secrets/           adaptador (SecretsProvider), proveedor Vault y gestor del pool de base con rotación
infra/                 Dockerfile, docker-compose.yml, setup-vault.sh, SQL de Postgres y de Vault
config/                variables NO secretas (puertos, audiencias, ventana horaria, CIDR permitidos, usuarios de demo)
scripts/               demos, matriz, verificación de la clave de firma
test/                  pruebas (unitarias, de integración con PostgreSQL real y de procesos reales)
.github/workflows/     CI: escaneo de secretos en el historial, pruebas y job de Doppler
```

Cada servicio es un proceso separado, con su propio entorno. El resource-service **no tiene ninguna ruta a un archivo de clave**: localiza la clave pública únicamente por la variable de entorno `PUBLIC_KEY_PEM` (o `PUBLIC_KEY_PATH`, alternativa; definir ambas es un error de arranque, y no definir ninguna también).

## Arquitectura integrada

```mermaid
flowchart LR
    C(["Cliente"])
    subgraph EDGE["red edge"]
        AUTH["auth-service :4000<br/>firma ES256 (clave privada)<br/>login + MFA simulado + /auth/elevate (JIT 15 min)"]
        RES["resource-service :4001<br/>valida firma, iss, aud, exp<br/>RBAC + ABAC (MFA, JIT, horario, IP, dept)"]
        RST["resource-restricted :4003<br/>misma imagen, ALLOWED_CIDRS = 203.0.113.0/24<br/>(para demostrar el rechazo por red)"]
    end
    subgraph DATA["red data (sin acceso desde auth-service)"]
        V["Vault<br/>Database Secrets Engine<br/>TTL 5 min / Max TTL 30 min"]
        PG[("PostgreSQL<br/>usuarios temporales<br/>mínimo privilegio")]
    end
    DOP[("Doppler<br/>configuración y secretos estáticos<br/>(CI y arranque local opcional)")]

    C -- "1. login (usuario, clave, aud, MFA)" --> AUTH
    AUTH -- "2. JWT ES256 (iss, aud, exp, roles, attr)" --> C
    C -- "3. Bearer JWT" --> RES
    C -. "3b. mismo JWT, IP fuera de rango" .-> RST
    C -- "JIT: justificación + MFA" --> AUTH
    RES -- "4. credenciales dinámicas (token con política mínima)" --> V
    V -- "5. CREATE ROLE temporal / DROP al vencer o revocar" --> PG
    RES -- "6. pool con el usuario temporal" --> PG
    DOP -. "inyecta en memoria<br/>(doppler run --)" .-> AUTH
    DOP -. "inyecta en memoria" .-> RES
```

### Flujo de una petición crítica (autenticación + autorización + secreto dinámico)

```mermaid
sequenceDiagram
    autonumber
    participant C as Cliente
    participant A as auth-service
    participant R as resource-service
    participant V as Vault
    participant P as PostgreSQL

    C->>A: POST /login (usuario, clave, audience, MFA)
    A-->>C: JWT {iss, aud, exp 5 min, roles[], attr{mfa, dept}}
    C->>A: POST /auth/elevate {role, justification, MFA}
    Note over A: Solo roles elegibles del usuario.<br/>TTL = min(solicitado, 15 min)
    A-->>C: JWT elevado {roles + rol JIT, attr.jit = true, exp ≤ 15 min}
    C->>R: GET /api/db/whoami  Bearer JWT elevado
    Note over R: 1) alg == ES256  2) firma (clave pública del entorno)<br/>3) iss, aud exacto, exp  4) RBAC  5) ABAC: mfa, jit, IP
    R->>V: (ya tenía lease vigente) GET database/creds/backend-service-role
    V->>P: CREATE ROLE v-token-... (TTL 5 min)
    V-->>R: usuario + clave + lease_id
    R->>P: consulta con el usuario efímero
    P-->>R: datos
    R-->>C: 200 {db_user: v-token-...}
    Note over R,V: A los 4 min (80% del TTL) el resource-service pide<br/>una credencial nueva, cambia el pool y revoca la vieja.<br/>Si Vault no responde y el lease vence: 503 (fail-closed).
```

La separación importante: **quién firma** (auth-service) no habla con la base ni con Vault; **quién habla con la base** (resource-service) no puede firmar tokens.

## Despliegue local con Docker Compose

**Requisitos:** Docker Desktop corriendo, Git Bash (Windows) o una terminal Linux/macOS, y Node 22.9 o superior solo para `npm test` y las demos. Todo se ejecuta desde la raíz del repo.

```bash
# 1. Secretos locales de infraestructura: se generan al azar y quedan en infra/.env (ignorado por Git)
printf 'POSTGRES_ADMIN_PASSWORD=%s\nVAULT_DB_PASSWORD=%s\nVAULT_DEV_ROOT_TOKEN=%s\n' \
  "$(openssl rand -hex 16)" "$(openssl rand -hex 16)" "$(openssl rand -hex 16)" > infra/.env

# 2. PostgreSQL y Vault
docker compose -f infra/docker-compose.yml up -d

# 3. Aprovisionar Vault: motor de base de datos, rol (TTL 5 min / Max 30 min), política mínima,
#    token del backend y claves de firma de PRUEBA. Escribe infra/.env.auth e infra/.env.resource
#    (no versionados, no se muestran). Con --test-role crea además un rol de 6 s para la prueba de rotación.
bash infra/setup-vault.sh

# 4. Auth-service y resource-service (más una segunda instancia restringida por red, en el puerto 4003)
docker compose -f infra/docker-compose.yml --profile app up -d --build
```

Qué hay después de cada paso:

| Servicio | URL (solo 127.0.0.1) | Quién lo alcanza por red |
|---|---|---|
| auth-service | http://localhost:4000 | red `edge` (no ve a Vault ni a PostgreSQL) |
| resource-service | http://localhost:4001 | redes `edge` y `data` |
| resource-restricted | http://localhost:4003 | redes `edge` y `data` |
| Vault | http://localhost:8200 | red `data` |
| PostgreSQL | localhost:5432 | red `data` |

Los contenedores de aplicación corren como usuario `node`, con sistema de archivos de solo lectura, sin capacidades de Linux (`cap_drop: ALL`) y con `no-new-privileges`. No reinician solos (`restart: "no"`): si no pueden obtener credenciales, terminan con error en lugar de quedar vivos sin acceso.

**Notas:** Vault en modo desarrollo guarda todo en memoria; si reiniciás su contenedor hay que volver a correr el paso 3 (y recrear los contenedores `app`). Para apagar todo: `docker compose -f infra/docker-compose.yml --profile app down -v`.

**Sin Docker (para desarrollar):** `npm install` y `npm test` corren sin Docker; ver [Qué se probó](#qué-se-probó-y-qué-no).

## Manual de pruebas contextuales (curl)

Con el stack levantado. Primero cargá las dos variables de demo **sin pegar su valor en ningún lado** (se leen del archivo no versionado):

```bash
DEMO_PASSWORD=$(grep '^DEMO_PASSWORD=' infra/.env.auth | cut -d= -f2)
MFA=$(grep '^MFA_SIMULATION_CODE=' infra/.env.auth | cut -d= -f2)
tok() { node -pe 'JSON.parse(require("fs").readFileSync(0)).access_token'; }
login() { curl -s -X POST localhost:4000/login -H 'content-type: application/json' \
  -d "{\"username\":\"$1\",\"password\":\"$DEMO_PASSWORD\",\"audience\":\"resource-a\"$2}" | tok; }
elevate() { curl -s -X POST localhost:4000/auth/elevate -H "Authorization: Bearer $1" -H 'content-type: application/json' \
  -d "{\"role\":\"$2\",\"justification\":\"$3\",\"mfa_code\":\"$MFA\"}" | tok; }

LUIS=$(login luis)                                  # reader
ANA=$(login ana)                                    # editor, SIN MFA
ANA_MFA=$(login ana ",\"mfa_code\":\"$MFA\"")       # editor, CON MFA
```

### A. Solicitudes DENEGADAS por claims o contexto

| # | Qué se intenta | Comando | Esperado |
|---|---|---|---|
| 1 | Sin token | `curl -i localhost:4001/api/records` | `401` |
| 2 | Rol insuficiente (reader intenta crear) | `curl -i -X POST localhost:4001/api/records -H "Authorization: Bearer $LUIS" -H 'content-type: application/json' -d '{"title":"x"}'` | `403 ROLE_NOT_ALLOWED` |
| 3 | Sin MFA (atributo `mfa=false`) | igual que 2 pero con `$ANA` | `403 MFA_REQUIRED` |
| 4 | Operación crítica sin elevación | `curl -i -X DELETE localhost:4001/api/records/r1 -H "Authorization: Bearer $ANA_MFA"` | `403 ROLE_NOT_ALLOWED` |
| 5 | Falsificar roles desde el cliente | igual que 2 con `-H 'x-roles: records-admin'` y `"roles":["editor"]` en el cuerpo | `403` (se ignoran: solo cuenta el JWT firmado) |
| 6 | **IP de origen no permitida** (el mismo token válido contra la instancia que solo acepta `203.0.113.0/24`) | `JIT=$(elevate "$ANA_MFA" data-exporter "Auditoría QA-204")` y `curl -i localhost:4003/api/exports/records -H "Authorization: Bearer $JIT"` | `403 NETWORK_NOT_ALLOWED` |
| 7 | **Fuera de horario** (ventana `09:00-18:00`, UTC-3) | `curl -i localhost:4001/api/exports/records -H "Authorization: Bearer $JIT"` **ejecutado fuera de esa ventana** | `403 OUTSIDE_TIME_WINDOW` |
| 8 | Audiencia equivocada (token de `resource-a` contra otro servicio) | cubierto por `test/zero-trust.test.js` y el demo (`npm run demo`) | `401` |

El caso 7 depende de la hora real del reloj; el caso se verifica de forma determinista en el escenario 8 de `npm run demo:authz` y en las pruebas.

### B. Elevación JIT exitosa

```bash
JIT=$(elevate "$ANA_MFA" records-admin "Borrado autorizado, ticket QA-123")   # token con exp <= 15 min
curl -i -X DELETE localhost:4001/api/records/r1 -H "Authorization: Bearer $JIT"        # 204
curl -s localhost:4001/api/db/whoami -H "Authorization: Bearer $JIT"                   # 200 {"db_user":"v-token-backend-s-..."}
curl -i localhost:4001/api/db/whoami -H "Authorization: Bearer $ANA_MFA"               # 403: sin elevación no se ve la base
elevate "$(login luis ",\"mfa_code\":\"$MFA\"")" records-admin "quiero borrar"        # luis no es elegible: sin token (403 NOT_ELIGIBLE)
```

### C. Comportamiento ante la revocación o el vencimiento de un lease de Vault

```bash
# C1. Revocación manual de TODOS los leases del rol (un administrador "corta" al backend)
set -a; . infra/.env; set +a       # solo contiene hex: es seguro cargarlo así
docker compose -f infra/docker-compose.yml exec -e VAULT_ADDR=http://127.0.0.1:8200 -e VAULT_TOKEN="$VAULT_DEV_ROOT_TOKEN" \
  vault vault lease revoke -prefix database/creds/backend-service-role
curl -s localhost:4001/api/db/whoami -H "Authorization: Bearer $JIT"      # 200 con OTRO db_user: el backend detectó el fallo, pidió credencial nueva y siguió

# C2. Vault congelado: la credencial vigente sirve hasta que vence; después, el backend se cierra (fail-closed)
docker compose -f infra/docker-compose.yml pause vault
curl -i localhost:4001/ready               # 200 mientras el lease vigente no venza; 503 después (máx. 5 min)
curl -i localhost:4001/api/db/whoami -H "Authorization: Bearer $JIT"      # 503 "no hay credenciales válidas" al vencer
docker compose -f infra/docker-compose.yml unpause vault                  # el backend se recupera solo, sin reiniciar

# C3. Ver los usuarios efímeros en PostgreSQL (solo existen los leases vigentes)
docker compose -f infra/docker-compose.yml exec postgres sh -c 'psql -U postgres -d appdb -c "\du"'
```

Para ver el log estructurado del backend durante estas pruebas: `docker compose -f infra/docker-compose.yml logs -f resource-service`. Los eventos esperados son `rotation.start`, `rotation.done`, `vault.lease.revoked`, `db.auth_failure`, `fail_closed` y `rotation.done reason=recovery`.

> **Pendiente de validar en una máquina limpia:** estos comandos están escritos y sus equivalentes están probados contra un PostgreSQL real y un Vault simulado, pero el stack Compose + Vault real todavía no lo ejecuté en este entregable. Ver [Qué se probó y qué no](#qué-se-probó-y-qué-no).

## Matriz de roles y atributos

Generada con `npm run matrix` a partir de la política declarativa (`src/resource-service/policy.js`). Si la política cambia, hay que volver a generarla.

| Rol | Recurso | Operación | Rutas | Atributos contextuales requeridos |
|---|---|---|---|---|
| `reader` | records | read | GET /api/records, GET /api/records/:id | attr.dept igual al dept del recurso |
| `editor` | records | read | GET /api/records, GET /api/records/:id | attr.dept igual al dept del recurso |
| `editor` | records | create | POST /api/records | attr.mfa = true |
| `editor` | records | update | PUT /api/records/:id | attr.mfa = true; sub igual al dueño del recurso |
| `records-admin` | records | delete | DELETE /api/records/:id | attr.mfa = true; attr.jit = true (token elevado); attr.dept igual al dept del recurso; IP de origen dentro de ALLOWED_CIDRS |
| `data-exporter` | exports | read | GET /api/exports/records | attr.mfa = true; attr.jit = true (token elevado); dentro de la ventana horaria; IP de origen dentro de ALLOWED_CIDRS |
| `records-admin` | db | inspect | GET /api/db/whoami | attr.mfa = true; attr.jit = true (token elevado); IP de origen dentro de ALLOWED_CIDRS |

Equivalencia con la rúbrica de la consigna: el rol **VIEWER** corresponde a `reader` (solo lectura de su departamento). Los roles `records-admin` y `data-exporter` solo se obtienen por JIT; ningún usuario los tiene de forma permanente.

Sobre la **IP de origen** (atributo de red): se compara `req.ip` con `ALLOWED_CIDRS` (`net.BlockList`). `X-Forwarded-For` se **ignora** salvo que se active `TRUST_PROXY` explícitamente, porque si no cualquiera podría declarar la IP que quiera. Si `ALLOWED_CIDRS` está vacío se **deniega** todo lo crítico (fail-closed). En el compose las IP privadas de Docker están permitidas; la instancia del puerto 4003 solo acepta `203.0.113.0/24` para poder demostrar el rechazo.

## Evidencia de logs

### Autorización (generada con `npm run demo:authz`, 10 escenarios)

Cada decisión queda registrada con `sub`, `jti`, recurso, operación, IP, audiencia, roles, decisión y motivo. El log **nunca incluye el token ni claves**.

```text
### 2. luis (reader) intenta crear: RECHAZADO por RBAC (rol)
{"svc":"resource-a","sub":"luis","resource":"records","operation":"create","method":"POST","path":"/api/records","ip":"127.0.0.1","aud":"resource-a","roles":["reader"],"decision":"DENY","reason":"ROLE_NOT_ALLOWED","jit":false}
--> HTTP 403

### 3. ana sin MFA intenta crear: RECHAZADO por ABAC (attr.mfa=false)
{"svc":"resource-a","sub":"ana","resource":"records","operation":"create","roles":["reader","editor"],"decision":"DENY","reason":"MFA_REQUIRED","jit":false}
--> HTTP 403

### 6. ana solicita elevación JIT con justificación y MFA
{"svc":"auth-service","event":"elevate","result":"ALLOW","sub":"ana","role":"data-exporter","ttl":900,"justification":"Exportación para auditoría trimestral, ticket QA-204"}
--> HTTP 200 (expires_in=900s, rol elevado=data-exporter)

### 7. ana exporta con token JIT DENTRO de la ventana horaria: PERMITIDO
{"svc":"resource-a","sub":"ana","resource":"exports","operation":"read","roles":["reader","editor","data-exporter"],"decision":"ALLOW","reason":"OK","jit":true,"attr":{"elevated_role":"data-exporter"}}
--> HTTP 200

### 8. ana exporta con el MISMO token FUERA de la ventana horaria: RECHAZADO por ABAC
{"svc":"resource-a","sub":"ana","resource":"exports","operation":"read","decision":"DENY","reason":"OUTSIDE_TIME_WINDOW","jit":true}
--> HTTP 403

### 9. luis pide elevación sin ser elegible
{"svc":"auth-service","event":"elevate","result":"DENY","reason":"NOT_ELIGIBLE","sub":"luis"}
--> HTTP 403

### 10. token JIT válido y dentro del horario, pero desde una IP NO permitida: RECHAZADO por ABAC (red)
{"svc":"resource-a","sub":"ana","resource":"exports","operation":"read","ip":"127.0.0.1","decision":"DENY","reason":"NETWORK_NOT_ALLOWED","jit":true}
--> HTTP 403
```

(Salida abreviada: se quitaron `ts`, `jti` y algunos campos para que entre; la salida completa sale de `npm run demo:authz`.)

### Rotación y expiración de secretos (generada con `npm run demo:secrets`)

> **Origen de esta evidencia:** PostgreSQL 16 **real** y Vault **simulado** (`test/helpers/mock-vault.js`, que imita la API HTTP de Vault). El TTL es de 6 s para que se vea en segundos (el rol real es de 5 min). Los logs del stack real se generan con `npm run demo:secrets:live` (ver más abajo); **no los incluyo hasta haberlos corrido**.

```text
1. Arranque: el backend pide credenciales a Vault y conecta con el usuario temporal
 0.2s vault.creds.requested   role=backend-service-role
 0.2s vault.creds.received    username=v-token-backend-s-cdc9c556-...  lease_duration_s=6
 0.2s db.connect.ok / rotation.scheduled in_s=3          (rota al 50% del TTL en la demo; al 80% en el rol real)

2. Rotación ANTES de vencer, sin consultas fallidas (consultas #1 a #9: todas OK)
 3.2s rotation.start reason=lease-near-expiry
 3.3s db.connect.ok db_user=v-token-backend-s-14a7f89c-...
 3.3s rotation.done previous_user=v-token-backend-s-cdc9c556-...
 3.3s vault.lease.revoked / db.pool.retired why=rotated  (el usuario viejo se borra)

3. Un administrador revoca el lease a mano
 6.6s db.pool.idle_error code=57P01   ->  db.auth_failure code=28P01
 6.6s rotation.start reason=auth-failure -> rotation.done
 6.6s consulta justo después de la revocación (se recupera sola): OK  usuario=v-token-backend-s-55353ec2-...

4. Vault se cae: al vencer el lease, el backend CIERRA el acceso (fail-closed)
 9.6s rotation.failed "No se pudo contactar a Vault"   (reintenta con espera creciente)
12.6s fail_closed "no se pudo renovar y el lease venció"
13.1s consulta con Vault caído: 503 (fail-closed)  "no hay credenciales válidas"

5. Vuelve Vault: el backend se restablece solo, sin reiniciar el proceso
14.6s rotation.start reason=recovery -> db.connect.ok
```

## Cómo se defiende cada ataque

### Robo y reutilización de tokens

- **Firma asimétrica ES256.** Solo el auth-service tiene la clave privada. Los resource-services solo verifican con la pública: si alguien compromete un resource-service **no puede emitir tokens**. Con una clave compartida (HS256) sí podría.
- **`alg` fijo.** El header debe decir `ES256`; `none`, `HS256` y `RS256` se rechazan antes de mirar la firma (ataque de confusión de algoritmo).
- **`iss`, `aud`, `exp` obligatorios.** La audiencia se compara **de forma exacta** (no por prefijo ni por lista permisiva): un token emitido para `resource-a` es inútil en `resource-b` aunque la firma sea válida.
- **Ventanas efímeras.** Token normal: 5 minutos. Token JIT: máximo 15 minutos, aunque el cliente pida más. Un token robado deja de servir solo.
- **El cliente no decide sus privilegios.** Los roles y atributos viajan dentro del JWT firmado; cabeceras o cuerpos que digan otra cosa se ignoran.
- **Contexto.** Aun con un token válido, una operación crítica exige MFA, elevación JIT, horario y red. Un token robado fuera de la red permitida o fuera de horario falla.
- **Límite honesto:** no hay lista de revocación de JWT. Un token robado y usado dentro de su ventana y desde un contexto permitido funciona hasta que vence. Por eso las ventanas son cortas.

### Movimiento lateral

- **Segmentación de red (implementada en el compose).** `auth-service` solo está en la red `edge`: **no tiene ruta a PostgreSQL ni a Vault**. Solo el resource-service está en `edge` y `data`. Los puertos se publican solo en `127.0.0.1`.
- **Mínimo privilegio en cada capa.** El token de Vault del backend solo puede leer **ese** rol y revocar leases (`infra/vault/backend-policy.hcl`); no es root. El usuario efímero de PostgreSQL pertenece al grupo `app_rw` y solo tiene `SELECT/INSERT/UPDATE/DELETE` sobre las tablas de la app: sin `CREATE`, sin otras bases, sin superusuario. El auth-service no recibe `VAULT_TOKEN` ni credenciales de base; el resource-service no recibe la clave privada.
- **Contenedores endurecidos:** usuario no root, filesystem de solo lectura, sin capacidades, sin escalada de privilegios.
- **mTLS: NO implementado.** Entre servicios la comunicación del compose es HTTP dentro de redes privadas. En producción correspondería mTLS (cada servicio con su certificado y verificación mutua) o una malla de servicios; aquí está documentado como mejora, no como hecho.

### Persistencia del atacante

- **Credenciales de base de vida corta.** Si un atacante extrae el usuario y la clave de la base de la memoria del proceso, le sirven **como máximo 5 minutos** (Max TTL 30 min aunque se renueve). No hay una contraseña de base "para siempre" en ningún archivo ni variable.
- **Revocación inmediata.** `vault lease revoke -prefix database/creds/backend-service-role` elimina los usuarios y corta sus sesiones; el backend se recupera con credenciales nuevas, el atacante no.
- **Fail-closed.** Si Vault no responde y el lease vence, el backend responde 503 y no cae en ninguna credencial de respaldo (no existe una).
- **Sin secretos en disco ni en Git.** La clave privada y el token de Vault llegan por variables de entorno (Doppler o archivos locales no versionados); `.env*`, `*.pem` y `*.key` están en `.gitignore` y el CI escanea el historial con gitleaks.
- **Límite honesto:** si el atacante controla el proceso del resource-service, puede usar su lease mientras viva y pedir otros nuevos con el token de Vault. La defensa es acotar el token (política mínima), los TTL y la revocación, más detección en los logs.

## Configuración, Doppler y CI

- **Qué es configuración y qué es secreto.** `config/*.env` solo tiene valores no secretos (puertos, audiencia, horario, CIDR, direcciones). Los valores de infraestructura (`VAULT_ADDR`, `DB_HOST`, etc.) se leen **siempre** de variables de entorno: el código no tiene URLs ni hosts fijos; el compose y Doppler los sobreescriben.
- **Secretos:** `PRIVATE_KEY_PEM` (auth), `PUBLIC_KEY_PEM` y `VAULT_TOKEN` (resource) llegan por entorno desde Doppler (`npm run start:auth:doppler`, `npm run start:resource:doppler`) o, en local, desde `infra/.env.auth` / `infra/.env.resource`, generados por `setup-vault.sh` y no versionados.
- **CI (`.github/workflows/deploy.yml`):**
  - Permisos mínimos (`contents: read`).
  - Job `secret-scan`: **gitleaks** sobre todo el historial; falla si encuentra una clave o token.
  - Job `test`: `npm test` con un PostgreSQL efímero de la propia corrida.
  - Job `deploy` (solo `main` y solo si la variable del repo `DOPPLER_ENABLED` vale `true`): `doppler run -- node scripts/verify-signing-key.mjs`, que inyecta la clave **en memoria** del proceso hijo y solo imprime la huella de la clave pública.
- **Doppler: estado.** El código y el workflow están listos, pero **el uso comprobado depende de configurar una cuenta de Doppler** (proyecto, configuración, *service token* de solo lectura como secreto de repo `DOPPLER_TOKEN` y variable `DOPPLER_ENABLED=true`). Hasta que eso se haga, el job `deploy` se omite y no hay evidencia de ejecución con Doppler en este repositorio.

## Qué se probó y qué no

**Comprobado (ejecutado):**
- `npm test` en verde. Sin base de datos corren las pruebas unitarias y de autorización; con `TEST_PG_ADMIN_URL` apuntando a un PostgreSQL se suman las de integración. Resultado de la última corrida: **68 de 69 pasan con PostgreSQL** (la restante es la prueba opt-in contra Vault real, que se omite sin `VAULT_DEV_ROOT_TOKEN`) y **53 de 54 sin PostgreSQL**, 0 fallas en ambos casos.
- Pruebas de rechazo de token: `alg: none`, algoritmo distinto, firma ajena, token expirado, `iss` y `aud` incorrectos, token de otra audiencia.
- RBAC + ABAC, JIT con tope de 15 minutos, no elegibles, atributos (MFA, JIT, horario, **red**), `X-Forwarded-For` ignorado, CIDR inválido que impide el arranque.
- Rotación de credenciales, revocación manual, caída y recuperación de Vault, `stop()` que revoca el lease, usuario efímero con mínimo privilegio. Todo con **PostgreSQL 16 real** y **Vault simulado**.
- `test/e2e-processes.test.js`: levanta **procesos reales** de `auth-service` y `resource-service` (sin importar las apps): sin Vault o sin `VAULT_TOKEN` el resource-service termina con código 1; flujo completo login → 403 → JIT → 200 con usuario efímero → instancia restringida por IP → 403 → revocación y 200 con otro usuario → `SIGTERM` revoca los leases.
- Escaneo del historial con **gitleaks** (ver más abajo).

**NO comprobado todavía (honestidad):**
- **El stack real Docker Compose + Vault no se ejecutó en este entregable.** `infra/docker-compose.yml` y `infra/setup-vault.sh` están validados solo en sintaxis (`bash -n`, YAML). Los logs de rotación que muestro vienen de un Vault *simulado*. Esto es lo que señaló la devolución del Checkpoint 4 y lo que queda por correr en una máquina limpia: `docker compose up`, `setup-vault.sh --test-role`, `npm run test:real-vault` y `npm run demo:secrets:live`. Cuando se corran, sus logs reales se agregan a este README identificados como "Vault real".
- `test/real-vault.test.js` (rotación de ~14 s sin fallas, revocación y recuperación contra Vault real) está escrito pero **sin ejecutar**.
- mTLS y rotación automática en caliente de la clave de firma JWT: **no implementados**.
- El job `deploy` con Doppler y los jobs de GitHub Actions no se probaron end to end sin una cuenta de Doppler; el job `secret-scan` y `test` se verán en la pestaña Actions.
- MFA y IP/atributos de dispositivo son **simulados** (código de MFA fijo en entorno; la IP se toma de `req.ip`). Un MFA real (TOTP/WebAuthn) y atributos de dispositivo (postura, certificado) quedan como trabajo futuro.
- Token de Vault del backend: periódico de 24 h pero el backend no lo renueva; en producción se usaría AppRole o identidad de la plataforma. Vault corre en modo desarrollo (sin TLS, en memoria, token root conocido): solo para pruebas locales.

### Historial de Git sin secretos

El historial original contenía claves de **prueba** (`keys/es256-private.pem` y `keys/rs256-private.pem`, commit del Checkpoint 2) que `gitleaks 8.18.4` detectó. No protegían ningún sistema real, pero la consigna exige un historial limpio, así que se reescribió con `git filter-branch` quitando la carpeta `keys/` de **todos** los commits, se limpió el reflog y se volvió a escanear: *no leaks found*. Los hashes de los commits cambian (los mensajes se conservan). Desde esta entrega las claves de prueba se generan en tiempo de ejecución (`openssl` en `setup-vault.sh`, o en memoria en las demos y pruebas) y nunca se escriben en el repo.

Para verificarlo cualquiera puede correr `gitleaks detect --source . --redact`, o mirar el job `secret-scan` del CI.

## Evolución respecto de los módulos anteriores

| Módulo | Lo que había | Lo que cambia en la entrega final |
|---|---|---|
| 2: identidad | JWT ES256 firmado, `iss/aud/exp` validados, claves en `keys/` | Las claves **ya no están en archivos**: llegan por entorno (`PRIVATE_KEY_PEM` / `PUBLIC_KEY_PEM`). Se quitó `keys/` del árbol y del historial. |
| 3: autorización | RBAC + ABAC (MFA, dept, horario) y JIT de 15 min | Se suma el atributo de **red (IP de origen)** a las operaciones críticas y se regenera la matriz. El token JIT elevado se usa contra el resource-service, que además lo usa para acceder a la base (`/api/db/whoami`). |
| 4: secretos | Vault + Doppler con mock-vault | Compose **completo** (backend incluido) con redes segmentadas, contenedores endurecidos, generación de claves por `setup-vault.sh`, procesos reales en las pruebas, escaneo de historial en el CI. Corrección del conteo de pruebas (default vs con PostgreSQL). |

Cada cambio de política vuelve a exigir `npm run matrix` y `npm run demo:authz` para que la matriz y los logs de este README coincidan con el código.

## Uso de IA

Este repositorio se desarrolló con asistencia de IA (Claude). El código se ejecutó y las pruebas se corrieron antes de entregarlo; las decisiones de diseño están justificadas arriba para poder defenderlas, y lo que no se pudo ejecutar está declarado explícitamente en "Qué se probó y qué no".
