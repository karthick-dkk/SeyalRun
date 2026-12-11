# Build context: rust/   docker build -f Dockerfile -t seyalrun-recording-service-rs ./rust
FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p recording-service

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/recording-service /recording-service
EXPOSE 8104
# Same UID as the Python services (appuser 10001): the shared log volume and
# recording-service.jsonl in it belong to that user.
USER 10001:10001
ENTRYPOINT ["/recording-service"]
