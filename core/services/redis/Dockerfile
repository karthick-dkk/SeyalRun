# SeyalRun's Redis: the upstream image plus current Alpine security fixes.
# Upstream redis:7-alpine can lag Alpine's patched OpenSSL/busybox by weeks;
# `apk upgrade` at build time picks them up (VA L3).
FROM redis:7-alpine
RUN apk upgrade --no-cache
# compose already runs it as redis (docker-compose.yml); say so in the image too.
USER redis
