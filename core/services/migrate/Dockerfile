# seyalrun-migrate: the Alembic migrations of every service, in one image.
#
# The Rust service images are distroless (no Python), so they cannot run their
# own schema migrations; Alembic still owns every schema. This image carries, per
# service, exactly what `python -m alembic` needs: migrations/, alembic.ini, the
# app package its env.py imports settings and models from, and the shared libs.
#
#   docker compose run --rm --no-deps -T migrate identity-service           # upgrade head
#   docker compose run --rm --no-deps -T migrate identity-service current
#
# Build context: ./core (needs libs/ and every services/<svc>/).
FROM python:3.12-slim AS build
WORKDIR /build
COPY services/migrate/requirements.txt .
RUN pip install --no-cache-dir --retries 10 --timeout 120 --target=/deps -r requirements.txt

FROM python:3.12-slim
# Current Debian security patches on every rebuild (the slim tag lags them).
RUN apt-get update && apt-get -y upgrade && rm -rf /var/lib/apt/lists/*
RUN useradd -r -u 10001 -m appuser
WORKDIR /migrate
COPY --from=build /deps /usr/local/lib/python3.12/site-packages
COPY libs ./libs

COPY services/identity-service/app ./identity-service/app
COPY services/identity-service/migrations ./identity-service/migrations
COPY services/identity-service/alembic.ini ./identity-service/alembic.ini

COPY services/inventory-service/app ./inventory-service/app
COPY services/inventory-service/migrations ./inventory-service/migrations
COPY services/inventory-service/alembic.ini ./inventory-service/alembic.ini

COPY services/terminal-service/app ./terminal-service/app
COPY services/terminal-service/migrations ./terminal-service/migrations
COPY services/terminal-service/alembic.ini ./terminal-service/alembic.ini

COPY services/recording-service/app ./recording-service/app
COPY services/recording-service/migrations ./recording-service/migrations
COPY services/recording-service/alembic.ini ./recording-service/alembic.ini

COPY services/automation-service/app ./automation-service/app
COPY services/automation-service/migrations ./automation-service/migrations
COPY services/automation-service/alembic.ini ./automation-service/alembic.ini

COPY services/zabbix-integration-service/app ./zabbix-integration-service/app
COPY services/zabbix-integration-service/migrations ./zabbix-integration-service/migrations
COPY services/zabbix-integration-service/alembic.ini ./zabbix-integration-service/alembic.ini

COPY services/metrics-service/app ./metrics-service/app
COPY services/metrics-service/migrations ./metrics-service/migrations
COPY services/metrics-service/alembic.ini ./metrics-service/alembic.ini

COPY services/posture-service/app ./posture-service/app
COPY services/posture-service/migrations ./posture-service/migrations
COPY services/posture-service/alembic.ini ./posture-service/alembic.ini

COPY --chmod=0755 services/migrate/migrate.py /usr/local/bin/seyalrun-migrate

# libs/ sits beside the service directories here (in a service image both are
# under /app, the working directory); PYTHONPATH puts it back on the path.
# No bytecode: compose runs this image on a read-only root filesystem.
ENV PYTHONPATH=/migrate \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Fail the BUILD, not a customer's upgrade, if an env.py or a revision starts
# importing something this image does not carry. Placeholder secrets only make
# the settings validate; nothing here connects to a database.
COPY services/migrate/check_imports.py /tmp/check_imports.py
RUN set -e; \
    for d in /migrate/*-service; do \
      ( cd "$d" && \
        DB_PASSWORD=build JWT_SECRET=build SERVICE_JWT_SECRET=build API_TOKEN_PEPPER=build \
        ZA_VAULT_PASSWORD=build ZA_VAULT_SALT=build ZABBIX_WEBHOOK_HMAC_SECRET=build \
        python /tmp/check_imports.py ); \
    done; \
    rm /tmp/check_imports.py

USER appuser
ENTRYPOINT ["seyalrun-migrate"]
