# Build context: rust/   docker build -f crates/api-gateway/Dockerfile -t seyalrun-api-gateway-rs ./rust
# (no --locked: rust/Cargo.lock must be refreshed once for this crate (axum, tokio-tungstenite, redis, ...))
FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release -p api-gateway

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/api-gateway /api-gateway
EXPOSE 8000
# Same UID as the Python services (appuser 10001): the shared log volume and
# api-gateway.jsonl in it belong to that user.
USER 10001:10001
ENTRYPOINT ["/api-gateway"]
