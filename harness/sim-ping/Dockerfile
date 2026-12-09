FROM node:22-alpine
WORKDIR /srv
COPY package.json ./
RUN npm install --no-audit --no-fund --omit=dev
COPY server.mjs ./
CMD ["node", "server.mjs"]
