# Imagen del backend (auth-service y resource-service comparten imagen; el comando lo define docker-compose).
# No contiene ningún secreto: claves, token de Vault y contraseñas entran por variables de entorno en tiempo de ejecución.
FROM node:22-alpine
ENV NODE_ENV=production
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev
COPY src ./src
COPY config ./config
USER node
