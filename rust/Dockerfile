# Build context: rust/   docker build -f Dockerfile -t seyalrun-recording-service-rs ./rust
FROM rust:1-slim AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p recording-service

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/recording-service /recording-service
EXPOSE 8104
USER nonroot
ENTRYPOINT ["/recording-service"]
