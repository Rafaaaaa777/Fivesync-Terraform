FROM node:20-slim

ENV NODE_ENV=production \
    PORT=8080

WORKDIR /app

COPY package.json ./
RUN npm install --omit=dev --no-audit --no-fund

# Código do servidor (nunca servido pela web: só a pasta public/ é estática)
COPY server.js field-crypto.js db-bootstrap.js security-utils.js ./
COPY public ./public

# Roda sem root, em porta alta
RUN useradd --system --uid 10001 --no-create-home appuser
USER appuser

EXPOSE 8080
CMD ["node", "server.js"]
