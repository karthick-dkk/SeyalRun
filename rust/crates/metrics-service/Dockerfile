# Build context: rust/   docker build -f crates/metrics-service/Dockerfile -t seyalrun-metrics-service-rs ./rust
FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p metrics-service

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/metrics-service /metrics-service
EXPOSE 8107
# Same UID as the Python services (appuser 10001): the shared log volume and
# metrics-service.jsonl in it belong to that user.
USER 10001:10001
ENTRYPOINT ["/metrics-service"]
