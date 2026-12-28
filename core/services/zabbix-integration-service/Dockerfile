# Build context: repo root (needs access to libs/)
FROM python:3.12-slim AS build
WORKDIR /build
COPY services/zabbix-integration-service/requirements.txt .
RUN pip install --no-cache-dir --retries 10 --timeout 120 --target=/deps -r requirements.txt

FROM python:3.12-slim
# Current Debian security patches on every rebuild (the slim tag lags them).
RUN apt-get update && apt-get -y upgrade && rm -rf /var/lib/apt/lists/*
RUN useradd -r -u 10001 -m appuser
WORKDIR /app
COPY --from=build /deps /usr/local/lib/python3.12/site-packages
COPY libs ./libs
COPY services/zabbix-integration-service/app ./app
COPY monitoring/services.json ./monitoring/services.json
COPY services/zabbix-integration-service/migrations ./migrations
COPY services/zabbix-integration-service/alembic.ini ./alembic.ini
RUN mkdir -p /var/log/seyalrun && chown appuser:appuser /var/log/seyalrun
USER appuser
EXPOSE 8106
CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8106"]
