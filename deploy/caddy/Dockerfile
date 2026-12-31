# gai-caddy: patched Caddy v2.11.9 compiled from source + static GAI Portal SPA bundle.
ARG NODE_IMAGE=node:22.23.5-bookworm-slim
ARG CADDY_IMAGE=caddy:2.11.9-alpine
ARG CADDY_GO_IMAGE=golang:1.27.5-alpine
ARG XCADDY_VERSION=v0.4.7
ARG CADDY_VERSION=v2.11.9
ARG CADDY_X_NET_VERSION=v0.64.0
ARG CADDY_COMPRESS_VERSION=v1.20.2

FROM ${NODE_IMAGE} AS web-build
WORKDIR /app/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM ${CADDY_GO_IMAGE} AS caddy-build
ARG XCADDY_VERSION
ARG CADDY_VERSION
ARG CADDY_X_NET_VERSION
ARG CADDY_COMPRESS_VERSION
ENV CGO_ENABLED=0
RUN go install "github.com/caddyserver/xcaddy/cmd/xcaddy@${XCADDY_VERSION}" \
 && xcaddy build "${CADDY_VERSION}" \
      --replace "golang.org/x/net=golang.org/x/net@${CADDY_X_NET_VERSION}" \
      --replace "github.com/klauspost/compress=github.com/klauspost/compress@${CADDY_COMPRESS_VERSION}" \
      --output /tmp/caddy

FROM ${CADDY_IMAGE}
# Take Alpine's security fixes that are newer than the pinned Caddy image. Remove once the base image includes them:
# - CVE-2026-124709 in libcrypto3 3.5.9-r0 (fixed in 3.5.9-r2 and later)
# - CVE-2026-140044 in busybox 1.37.0-r31 (fixed in 1.37.0-r32)
RUN apk upgrade --no-cache libcrypto3 libssl3 busybox busybox-binsh ssl_client
COPY --from=caddy-build --chmod=0755 /tmp/caddy /usr/bin/caddy
COPY --from=web-build /app/web/dist /srv/portal
