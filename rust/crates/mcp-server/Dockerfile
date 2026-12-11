# Build context: rust/   docker build -f crates/mcp-server/Dockerfile -t seyalrun-mcp-server-rs ./rust
FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p mcp-server

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/mcp-server /mcp-server
EXPOSE 8110
# Internet-facing and secret-free, like the Python image: no signing code, no log volume (stdout only).
USER 10001:10001
ENTRYPOINT ["/mcp-server"]
