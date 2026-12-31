# Builds the bare-metal SeyalRun packages (.deb and .rpm) for the build machine's
# architecture. Build context: the repository root.
#
#   packaging/build.sh 4.0.0            -> dist/seyalrun_4.0.0_<arch>.deb, .rpm
#
# The tree is assembled at its final path (/opt/seyalrun) so that every script
# pip writes carries the right interpreter path, on the oldest C library the
# packages support (AlmaLinux 8, glibc 2.28): anything compiled here also runs on
# Debian 12, Ubuntu 22.04/24.04 and RHEL 9. The Python runtime is a pinned
# standalone build, so the target's own Python version does not matter.

# The web UI is a static bundle: build it on the build machine's own platform.
FROM --platform=$BUILDPLATFORM node:24-alpine AS frontend
WORKDIR /build
COPY core/services/frontend/package.json core/services/frontend/package-lock.json* ./
RUN npm config set fetch-retries 5 && npm install
COPY core/services/frontend/ ./
ARG VERSION=dev
ENV VITE_APP_VERSION=$VERSION
RUN npm run build

FROM almalinux:8 AS tree
RUN dnf install -y -q gcc make tar gzip findutils && dnf clean all
COPY packaging/versions.conf /tmp/versions.conf
RUN set -eu; . /tmp/versions.conf; arch=$(uname -m); \
    eval "sum=\$PBS_SHA256_${arch}"; \
    f="cpython-${PBS_PYTHON}+${PBS_RELEASE}-${arch}-unknown-linux-gnu-install_only_stripped.tar.gz"; \
    curl -fsSL --retry 5 -o /tmp/python.tgz "https://github.com/astral-sh/python-build-standalone/releases/download/${PBS_RELEASE}/${f}"; \
    echo "${sum}  /tmp/python.tgz" | sha256sum -c -; \
    mkdir -p /opt/seyalrun && tar -xzf /tmp/python.tgz -C /opt/seyalrun && rm /tmp/python.tgz; \
    /opt/seyalrun/python/bin/python3 --version
COPY packaging/services.txt /tmp/services.txt
COPY core/libs /opt/seyalrun/libs
COPY core/services /src/services
# Each service keeps its own pinned dependency set, exactly as its image does.
RUN set -eu; cd /opt/seyalrun; mkdir -p services; \
    grep -v '^#' /tmp/services.txt | while read -r svc port user; do \
      [ -n "$svc" ] || continue; d=services/$svc; mkdir -p "$d"; \
      cp -a /src/services/$svc/app "$d/app"; \
      [ ! -d /src/services/$svc/migrations ] || cp -a /src/services/$svc/migrations "$d/migrations"; \
      [ ! -f /src/services/$svc/alembic.ini ] || cp -a /src/services/$svc/alembic.ini "$d/alembic.ini"; \
      ln -s ../../libs "$d/libs"; \
      python/bin/python3 -m pip install --no-cache-dir --disable-pip-version-check --retries 10 --timeout 120 \
          --no-compile --target "$d/deps" -r /src/services/$svc/requirements.txt >/tmp/pip-$svc.log 2>&1 \
        || { tail -30 /tmp/pip-$svc.log; exit 1; }; \
      echo "  $svc: $(du -sh "$d/deps" | cut -f1)"; \
    done; \
    find . -name __pycache__ -prune -exec rm -rf {} + ; \
    find services libs -name '*.pyc' -delete
COPY --from=frontend /build/dist /usr/share/seyalrun/frontend
# Byte-compile once, here: the installed tree is read-only to the services.
RUN /opt/seyalrun/python/bin/python3 -m compileall -q -j 0 /opt/seyalrun/libs /opt/seyalrun/services >/dev/null 2>&1 || true
ARG VERSION=dev
COPY packaging/seyalrunctl packaging/seyalrun-run /opt/seyalrun/bin/
COPY packaging/nginx.conf.template .env.example /opt/seyalrun/share/
COPY packaging/services.txt /opt/seyalrun/share/services.txt
COPY ops/_db-lib.sh ops/backup-db.sh ops/restore-db.sh /opt/seyalrun/ops/
RUN chmod 755 /opt/seyalrun/bin/* && echo "$VERSION" > /opt/seyalrun/share/VERSION

FROM tree AS package
ARG PKG_VERSION=0.0.0
COPY packaging /packaging
RUN set -eu; . /tmp/versions.conf; arch=$(uname -m); eval "sum=\$NFPM_SHA256_${arch}"; \
    case "$arch" in x86_64) n=x86_64; pkgarch=amd64 ;; aarch64) n=arm64; pkgarch=arm64 ;; esac; \
    curl -fsSL --retry 5 -o /tmp/nfpm.tgz "https://github.com/goreleaser/nfpm/releases/download/v${NFPM_VERSION}/nfpm_${NFPM_VERSION}_Linux_${n}.tar.gz"; \
    echo "${sum}  /tmp/nfpm.tgz" | sha256sum -c -; tar -xzf /tmp/nfpm.tgz -C /usr/local/bin nfpm; \
    /opt/seyalrun/python/bin/python3 /packaging/gen-units.py /packaging/services.txt /build-units; \
    mkdir -p /out; cd /packaging; \
    for fmt in deb rpm; do VERSION="$PKG_VERSION" PKGARCH="$pkgarch" nfpm package -f nfpm.yaml -p $fmt -t /out/; done; \
    # File names only: "~" is the right pre-release marker inside the package \
    # (it sorts before the release), but GitHub rewrites it to "." in a release \
    # asset's name, which then no longer matches the checksum file. \
    for f in /out/*~*; do [ -e "$f" ] && mv "$f" "$(echo "$f" | tr '~' '-')"; done; \
    ls -la /out

FROM scratch AS out
COPY --from=package /out/ /
# This stage only carries the finished packages out of the build
# (`docker build --output`); it is never run. Declared anyway so that the image
# scanner's "no non-root USER" rule (DS-0002) holds for every Dockerfile here.
USER 65534:65534
