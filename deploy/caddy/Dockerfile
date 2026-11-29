# gai-caddy: Caddy reverse proxy + static GAI Portal SPA bundle (WP-10 T4).
ARG NODE_IMAGE=node:22.23.5-bookworm-slim
ARG CADDY_IMAGE=caddy:2.11.9-alpine

FROM ${NODE_IMAGE} AS web-build
WORKDIR /app/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM ${CADDY_IMAGE}
COPY --from=web-build /app/web/dist /srv/portal
