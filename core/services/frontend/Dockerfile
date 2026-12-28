# Build context: repo root (so future shared frontend libs could be added)
#
# --platform=$BUILDPLATFORM pins this stage to the machine doing the building,
# never the target architecture. The Vite/esbuild compile then always runs
# natively; under QEMU arm64 emulation esbuild's native binary dies with SIGILL
# ("uncaught target signal 4"), which is why the frontend used to publish as
# amd64-only — and why the release could not be deployed on an ARM64 host at
# all while every other service was multi-arch. The output is a static bundle,
# so it is architecture-independent: the nginx stage below still builds per
# target arch and just copies it in.
FROM --platform=$BUILDPLATFORM node:24-alpine AS build
WORKDIR /build
COPY services/frontend/package.json services/frontend/package-lock.json* ./
RUN npm config set fetch-retries 5 \
 && npm config set fetch-retry-mintimeout 20000 \
 && npm config set fetch-retry-maxtimeout 120000 \
 && npm install
COPY services/frontend/ ./
# Release version shown in the UI sidebar (AppShell.vue) — set by
# docker-publish.yml from the pushed git tag; "dev" for local/untagged builds.
ARG APP_VERSION=dev
ENV VITE_APP_VERSION=$APP_VERSION
RUN npm run build

# 1.30 on a supported Alpine (1.27's Alpine 3.21 is end-of-life).
FROM nginxinc/nginx-unprivileged:1.30-alpine
# The base image already defaults to a non-root user (that's the point of
# "-unprivileged"), so apk needs an explicit root switch to write its database.
# Picks up Alpine security patches published after the base image tag was last
# built upstream (e.g. CVE-2026-31789 in libssl3/libcrypto3) — apk upgrade alone
# isn't a one-time fix, it's what makes every rebuild pull current patches.
USER root
# The base image pins its optional nginx-module-* packages to the image's own
# nginx build, which stops apk from moving nginx to a patched release (1.30.6
# carried CVE-2026-118899, a pre-login TLS 1.3 DoS). We use none of those modules,
# so drop them and let nginx upgrade with everything else.
RUN apk update && apk upgrade --no-cache \
    && apk del --no-cache nginx-module-geoip nginx-module-image-filter nginx-module-njs nginx-module-xslt \
    && apk add --no-cache --upgrade nginx
COPY services/frontend/nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /build/dist /usr/share/nginx/html

# Already the base image's own default (confirmed via docker inspect) — declared
# explicitly here too since Trivy's Dockerfile linter (DS-0002) only reads this
# file's own text, not the inherited base-image user.
USER nginx
EXPOSE 8080
