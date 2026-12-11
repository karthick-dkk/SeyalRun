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

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /out/bin/inventory-service /inventory-service
EXPOSE 8102
# Same UID as the Python services (appuser 10001): the shared log volume (and the
# inventory-service.jsonl in it) belongs to that user.
USER 10001:10001
ENTRYPOINT ["/inventory-service"]
