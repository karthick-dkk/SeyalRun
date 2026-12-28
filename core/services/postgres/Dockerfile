# SeyalRun's PostgreSQL: the upstream image plus current Alpine security fixes,
# and without gosu. Upstream ships gosu, a Go binary built with an old Go
# toolchain that carried every Critical/High finding in this image (VA L3).
# Alpine's su-exec is a small C program with the same command line; the
# entrypoint is pointed at it, and nothing is left at the gosu path (scanners
# keep reporting a lower-layer binary when a file reappears at its path).
FROM postgres:16-alpine
RUN apk upgrade --no-cache \
 && apk add --no-cache su-exec \
 && rm -f /usr/local/bin/gosu /usr/local/bin/su-exec \
 && sed -i 's/exec gosu postgres /exec su-exec postgres /' /usr/local/bin/docker-*.sh \
 && ! grep -rq gosu /usr/local/bin/ \
 && su-exec postgres true

USER postgres
