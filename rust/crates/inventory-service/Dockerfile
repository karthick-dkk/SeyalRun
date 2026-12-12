# Build context: rust/   docker build -f crates/inventory-service/Dockerfile -t seyalrun-inventory-service-rs ./rust
FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
# Parallel codegen jobs; lower it on a small build host (the linker is the memory peak).
ARG CARGO_BUILD_JOBS=2
ENV CARGO_BUILD_JOBS=$CARGO_BUILD_JOBS
# Cache mounts keep the registry and compiled dependencies between builds (shared by all services).
RUN --mount=type=cache,target=/usr/local/cargo/registry --mount=type=cache,id=sr-target-bookworm,target=/src/target \
    cargo build --release --locked -p inventory-service \
    && mkdir -p /out/bin && cp target/release/inventory-service /out/bin/inventory-service

# Empty log dir owned by the service user: a fresh named volume mounted at /var/log/seyalrun is
# initialised writable (distroless has no shell to mkdir/chown).
RUN mkdir -p /out/var/log/seyalrun

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /out/bin/inventory-service /inventory-service
COPY --from=build --chown=10001:10001 /out/var/log/seyalrun /var/log/seyalrun
EXPOSE 8102
# Same UID as the Python services (appuser 10001): the shared log volume (and the
# inventory-service.jsonl in it) belongs to that user.
USER 10001:10001
ENTRYPOINT ["/inventory-service"]
