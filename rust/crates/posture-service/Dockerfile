# Build context: rust/   docker build -f crates/posture-service/Dockerfile -t seyalrun-posture-service-rs ./rust
FROM rust:1-slim AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p posture-service
RUN mkdir -p /out/var/lib/seyalrun/posture/uploads /out/var/lib/seyalrun/posture/staging

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/posture-service /posture-service
# Empty data dirs owned by the service user, so a fresh named volume mounted at
# /var/lib/seyalrun/posture is initialised writable (distroless has no shell to mkdir).
COPY --from=build --chown=10001:10001 /out/var/lib/seyalrun /var/lib/seyalrun
EXPOSE 8108
# Same UID as the Python services (appuser 10001): the shared log volume (and the
# posture-service.jsonl in it) belongs to that user.
USER 10001:10001
ENTRYPOINT ["/posture-service"]
