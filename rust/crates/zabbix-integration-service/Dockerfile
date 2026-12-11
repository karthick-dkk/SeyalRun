# Build context: rust/, plus the service registry as a named context:
#   docker build -f rust/crates/zabbix-integration-service/Dockerfile \
#     --build-context monitoring=core/monitoring -t seyalrun-zabbix-integration-service-rs ./rust
FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p zabbix-integration-service

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/zabbix-integration-service /zabbix-integration-service
# The agentless monitor endpoint reads the stack's service list (same file the Python image copies).
COPY --from=monitoring services.json /app/monitoring/services.json
EXPOSE 8106
# Same UID as the Python services (appuser 10001): the shared log volume and
# zabbix-integration-service.jsonl in it belong to that user.
USER 10001:10001
ENTRYPOINT ["/zabbix-integration-service"]
