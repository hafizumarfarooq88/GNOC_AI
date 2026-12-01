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
# Take Alpine's OpenSSL security fixes that are newer than the pinned Caddy image
# (CVE-2026-124709 in libcrypto3 3.5.9-r0, fixed in 3.5.9-r2 and later). Remove once the base image includes them.
RUN apk upgrade --no-cache libcrypto3 libssl3
COPY --from=web-build /app/web/dist /srv/portal
