# Build context: rust/   docker build -f crates/terminal-service/Dockerfile -t seyalrun-terminal-service-rs ./rust
FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
# Parallel codegen jobs; lower it on a small build host (the linker is the memory peak).
ARG CARGO_BUILD_JOBS=2
ENV CARGO_BUILD_JOBS=$CARGO_BUILD_JOBS
# Cache mounts keep the registry and compiled dependencies between builds (shared by all services).
RUN --mount=type=cache,target=/usr/local/cargo/registry --mount=type=cache,id=sr-target-bookworm,target=/src/target \
    cargo build --release --locked -p terminal-service \
    && mkdir -p /out/bin && cp target/release/terminal-service /out/bin/terminal-service

# Empty log dir owned by the service user: a fresh named volume mounted at /var/log/seyalrun is
# initialised writable (distroless has no shell to mkdir/chown).
RUN mkdir -p /out/var/log/seyalrun

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /out/bin/terminal-service /terminal-service
COPY --from=build --chown=10001:10001 /out/var/log/seyalrun /var/log/seyalrun
EXPOSE 8103
# Same UID as the Python services (appuser 10001): the shared log volume (and the
# terminal-service.jsonl in it) belongs to that user.
USER 10001:10001
ENTRYPOINT ["/terminal-service"]
