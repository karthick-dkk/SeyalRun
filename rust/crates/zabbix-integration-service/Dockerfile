# Build context: rust/, plus the service registry as a named context:
#   docker build -f rust/crates/zabbix-integration-service/Dockerfile \
#     --build-context monitoring=core/monitoring -t seyalrun-zabbix-integration-service-rs ./rust
FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p zabbix-integration-service

# Empty log dir owned by the service user: a fresh named volume mounted at /var/log/seyalrun is
# initialised writable (distroless has no shell to mkdir/chown).
RUN mkdir -p /out/var/log/seyalrun

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/zabbix-integration-service /zabbix-integration-service
COPY --from=build --chown=10001:10001 /out/var/log/seyalrun /var/log/seyalrun
# The agentless monitor endpoint reads the stack's service list (same file the Python image copies).
COPY --from=monitoring services.json /app/monitoring/services.json
EXPOSE 8106
# Same UID as the Python services (appuser 10001): the shared log volume and
# zabbix-integration-service.jsonl in it belong to that user.
USER 10001:10001
ENTRYPOINT ["/zabbix-integration-service"]
