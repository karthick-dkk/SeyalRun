# Build context: rust/   docker build -f crates/identity-service/Dockerfile -t seyalrun-identity-service-rs ./rust
FROM rust:1-slim AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p identity-service

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/identity-service /identity-service
EXPOSE 8101
# Same UID as the Python services (appuser 10001): the shared log volume and
# identity-service.jsonl in it belong to that user.
USER 10001:10001
ENTRYPOINT ["/identity-service"]
