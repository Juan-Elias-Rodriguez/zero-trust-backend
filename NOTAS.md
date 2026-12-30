# Notas del curso: Autenticación y gestión de secretos en el backend (Coderhouse, 2026)

Curso completado el 30/12/2026. Certificado en `certificado/`.

## Qué construí
Un backend Zero-Trust de punta a punta, en cuatro entregas que se fueron apilando:

1. **Diagnóstico** (checkpoint 1): relevamiento de secretos, flujos máquina a máquina, CI/CD y red de proyectos reales.
2. **Identidad asimétrica** (checkpoint 2): JWT ES256 firmado por un auth-service y validado por resource-services que solo tienen la clave pública. Se verifican `alg`, firma, `iss`, `aud` exacto y `exp`.
3. **Autorización contextual** (checkpoint 3): RBAC + ABAC con política declarativa (MFA, departamento, horario) y elevación JIT de 15 minutos con justificación.
4. **Secretos dinámicos** (checkpoint 4 y entrega final): credenciales de base de datos efímeras con Vault (TTL 5 min), rotación al 80% del TTL, fail-closed, configuración con Doppler y escaneo de secretos en el CI. En la entrega final se sumó el atributo de red (IP), el compose con redes segmentadas y la estructura en `src/`.

## Qué aprendí
- Quien firma los tokens no tiene que poder hablar con la base de datos, y quien habla con la base no tiene que poder firmar. Separarlos limita el daño de un compromiso.
- Un secreto que vive 5 minutos es un secreto mucho menos valioso para un atacante que uno que vive meses. La rotación debe ser automática y no cortar consultas.
- La seguridad hay que probarla con casos de rechazo, no solo con el caso feliz (algoritmo `none`, audiencia equivocada, token vencido, fuera de horario, IP fuera de rango).
- Un secreto que se commitea queda en el historial aunque se borre el archivo: hay que reescribir la historia (`git filter-branch`) y verificar con gitleaks.
- Dos archivos de prueba que comparten roles de un mismo servidor PostgreSQL chocan si corren en paralelo. Falló en el CI y no en mi máquina; se resolvió con `--test-concurrency=1`.

## Resultado y devoluciones
- Checkpoint 1: 96%. Checkpoint 2: 96%. Checkpoint 3: 93%. Checkpoint 4: 84%. Entrega final: 76% (aprobada).
- Lo que quedó pendiente según la devolución final: demostrar el consumo de Doppler en el arranque local (requiere mi cuenta de Doppler) y una prueba de rotación que no dependa de una variable manual.
- Después de la entrega: purgué las claves de prueba del historial, moví todo a `src/` y agregué gitleaks al CI.

## Qué no probé
El stack real de Docker Compose con Vault real no lo corrí de punta a punta; las pruebas usan PostgreSQL real y un Vault simulado. Está declarado en el README.
