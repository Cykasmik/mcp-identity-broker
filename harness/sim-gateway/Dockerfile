FROM node:22-alpine
RUN apk add --no-cache openssl
WORKDIR /srv
RUN npm init -y >/dev/null && npm install --no-audit --no-fund jose@6 >/dev/null
COPY server.mjs ./
CMD ["node", "server.mjs"]
