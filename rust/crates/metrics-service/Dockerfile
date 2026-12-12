# Build context: rust/   docker build -f crates/metrics-service/Dockerfile -t seyalrun-metrics-service-rs ./rust
FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p metrics-service

# Empty log dir owned by the service user: a fresh named volume mounted at /var/log/seyalrun is
# initialised writable (distroless has no shell to mkdir/chown).
RUN mkdir -p /out/var/log/seyalrun

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/metrics-service /metrics-service
COPY --from=build --chown=10001:10001 /out/var/log/seyalrun /var/log/seyalrun
EXPOSE 8107
# Same UID as the Python services (appuser 10001): the shared log volume and
# metrics-service.jsonl in it belong to that user.
USER 10001:10001
ENTRYPOINT ["/metrics-service"]
