# Build context: rust/   docker build -f crates/posture-service/Dockerfile -t seyalrun-posture-service-rs ./rust
FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
# Parallel codegen jobs; lower it on a small build host (the linker is the memory peak).
ARG CARGO_BUILD_JOBS=2
ENV CARGO_BUILD_JOBS=$CARGO_BUILD_JOBS
# Cache mounts keep the registry and compiled dependencies between builds (shared by all services).
RUN --mount=type=cache,target=/usr/local/cargo/registry --mount=type=cache,id=sr-target-bookworm,target=/src/target \
    cargo build --release --locked -p posture-service \
    && mkdir -p /out/bin && cp target/release/posture-service /out/bin/posture-service
RUN mkdir -p /out/var/lib/seyalrun/posture/uploads /out/var/lib/seyalrun/posture/staging

# Empty log dir owned by the service user: a fresh named volume mounted at /var/log/seyalrun is
# initialised writable (distroless has no shell to mkdir/chown).
RUN mkdir -p /out/var/log/seyalrun

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /out/bin/posture-service /posture-service
COPY --from=build --chown=10001:10001 /out/var/log/seyalrun /var/log/seyalrun
# Empty data dirs owned by the service user, so a fresh named volume mounted at
# /var/lib/seyalrun/posture is initialised writable (distroless has no shell to mkdir).
COPY --from=build --chown=10001:10001 /out/var/lib/seyalrun /var/lib/seyalrun
EXPOSE 8108
# Same UID as the Python services (appuser 10001): the shared log volume (and the
# posture-service.jsonl in it) belongs to that user.
USER 10001:10001
ENTRYPOINT ["/posture-service"]
