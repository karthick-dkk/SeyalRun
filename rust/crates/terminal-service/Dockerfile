# Build context: rust/   docker build -f crates/terminal-service/Dockerfile -t seyalrun-terminal-service-rs ./rust
FROM rust:1-slim AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p terminal-service

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/terminal-service /terminal-service
EXPOSE 8103
# Same UID as the Python services (appuser 10001): the shared log volume (and the
# terminal-service.jsonl in it) belongs to that user.
USER 10001:10001
ENTRYPOINT ["/terminal-service"]
