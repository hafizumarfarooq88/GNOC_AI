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
# Take Alpine's security fixes that are newer than the pinned Caddy image. Remove once the base image includes them:
# - CVE-2026-124709 in libcrypto3 3.5.9-r0 (fixed in 3.5.9-r2 and later)
# - CVE-2026-140044 in busybox 1.37.0-r31 (fixed in 1.37.0-r32)
RUN apk upgrade --no-cache libcrypto3 libssl3 busybox busybox-binsh ssl_client
COPY --from=web-build /app/web/dist /srv/portal
