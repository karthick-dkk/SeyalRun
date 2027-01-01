# Build context: rust/, plus the Python service dir as a named context (its requirements.txt
# is the source of truth for the ansible / salt toolchain the executors shell out to):
#   docker build -f rust/crates/automation-service/Dockerfile \
#     --build-context automation=core/services/automation-service -t seyalrun-automation-service-rs ./rust
FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
# Parallel codegen jobs; lower it on a small build host (the linker is the memory peak).
ARG CARGO_BUILD_JOBS=2
ENV CARGO_BUILD_JOBS=$CARGO_BUILD_JOBS
# Cache mounts keep the registry and compiled dependencies between builds (shared by all services).
RUN --mount=type=cache,target=/usr/local/cargo/registry --mount=type=cache,id=sr-target-bookworm,target=/src/target \
    cargo build --release --locked -p automation-service \
    && mkdir -p /out/bin && cp target/release/automation-service /out/bin/automation-service

# The executors run ansible-playbook / ansible-vault / salt-ssh / ssh / ssh-agent / ssh-add /
# sshpass / bash as subprocesses, exactly like the Python service, so the runtime image carries
# the same toolchain (same requirements, same base) and only the service itself is Rust.
FROM python:3.12-slim AS tools
WORKDIR /build
COPY --from=automation requirements.txt .
RUN pip install --no-cache-dir --retries 10 --timeout 120 --target=/deps -r requirements.txt

FROM python:3.12-slim
RUN apt-get update && apt-get -y upgrade && rm -rf /var/lib/apt/lists/*
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client sshpass && rm -rf /var/lib/apt/lists/*
RUN useradd -r -u 10001 -m appuser
COPY --from=tools /deps /usr/local/lib/python3.12/site-packages
COPY --from=tools /deps/bin /usr/local/bin
COPY --from=build /out/bin/automation-service /usr/local/bin/automation-service
# The binary carries SCAP Security Guide content (BSD-3-Clause).
COPY crates/automation-service/content/ssg/LICENSE /usr/share/doc/scap-security-guide/LICENSE
RUN mkdir -p /var/log/seyalrun && chown appuser:appuser /var/log/seyalrun
USER 10001:10001
WORKDIR /home/appuser
EXPOSE 8105
ENTRYPOINT ["/usr/local/bin/automation-service"]
