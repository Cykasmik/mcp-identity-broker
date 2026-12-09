# mcp-identity-broker production image, built for OpenShift and disconnected networks.
#
# - Red Hat UBI base images; point BUILDER_IMAGE / RUNTIME_IMAGE at your mirror registry.
# - Dependencies come only from package-lock.json (npm ci); set NPM_REGISTRY to your npm mirror.
#   Nothing is downloaded when the container runs.
# - Runs as any UID with group 0 (OpenShift's restricted SCC), with a read-only root filesystem:
#   the only writable path is /var/lib/broker (mount a volume there).
ARG BUILDER_IMAGE=registry.access.redhat.com/ubi9/nodejs-22:latest
ARG RUNTIME_IMAGE=registry.access.redhat.com/ubi9/nodejs-22-minimal:latest

FROM ${BUILDER_IMAGE} AS build
ARG NPM_REGISTRY=
USER 0
WORKDIR /app
COPY package.json package-lock.json tsconfig.json ./
RUN if [ -n "$NPM_REGISTRY" ]; then npm config set registry "$NPM_REGISTRY"; fi \
 && npm ci --no-audit --no-fund --ignore-scripts
COPY src ./src
RUN npm run build && npm prune --omit=dev --no-audit --no-fund

FROM ${RUNTIME_IMAGE}
USER 0
WORKDIR /app
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
COPY package.json ./
COPY frontend ./frontend
# The extension builder ships too, so it can be built from this image inside the disconnected network.
COPY extension ./extension
# data/ (the default vault and consent paths) lives on the volume.
RUN mkdir -p /var/lib/broker && ln -s /var/lib/broker /app/data \
 && chgrp -R 0 /app /var/lib/broker \
 && chmod -R g=u,o-w /app \
 && chmod 0770 /var/lib/broker
ENV NODE_ENV=production \
    PORT=8080 \
    NPM_CONFIG_UPDATE_NOTIFIER=false \
    NO_UPDATE_NOTIFIER=1
USER 1001
EXPOSE 8080
CMD ["node", "dist/server.js"]
