# Dev/parity image for the Rust migration: Rust + Python + rust-anything. Nothing runs on the host.
#   docker build -t seyalrun-rust-dev -f rust/dev/Dockerfile rust/dev
FROM node:22-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-venv python3-pip pkg-config libssl-dev build-essential \
 && rm -rf /var/lib/apt/lists/*
ENV RUSTUP_HOME=/opt/rustup CARGO_HOME=/opt/cargo PATH=/opt/py/bin:/opt/cargo/bin:$PATH
RUN curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal -c clippy -c rustfmt
RUN npm i -g rust-anything@5.2.0
RUN python3 -m venv /opt/py && /opt/py/bin/pip install -q --retries 8 --timeout 60 pytest sqlalchemy pyjwt cryptography pyyaml
ENV CARGO_TARGET_DIR=/cache/target
WORKDIR /repo
