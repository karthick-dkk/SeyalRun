# Rust migration (spike)

Strangler migration: Rust services replace Python ones behind the existing
gateway, one at a time. Same routes, headers, JSON shapes and database;
Alembic keeps owning the schema until the last Python service is gone.

| Crate | Replaces | Status |
|---|---|---|
| `sr-servicetoken` | `core/libs/servicetoken` | done; verifies Python-minted tokens |
| `recording-service` | `core/services/recording-service` | ported incl. S3 tiering; Dockerfile and `docker-compose.rust.yml` (opt-in). Missing: JSONL file log |

## Parity gate
`parity/recording_diff.py` runs the Python and Rust service against one
Postgres and checks: identical digest/size on write, cross-verification of each
other's rows, tamper detection, error bodies, and response key sets.
`parity/recording_s3_diff.py` does the same for S3 tiering with a local S3 stand-in: each service tiers, the other reads. Both need the Python service on 8104 and the Rust one on 8204.

Run the Rust one in Docker: `docker compose -f docker-compose.yml -f docker-compose.rust.yml up -d --build recording-service`. The image is 56 MB (distroless, non-root, read-only root filesystem).

## Spike measurements (debug build, Mac, 500 sequential verify calls)
Python p50 10.7 ms / p99 46.6 ms / 23 MB RSS; Rust p50 1.9 ms / p99 3.7 ms / 13 MB RSS.

## Known gaps
- The Python service has the same retention gap this port fixed: after a purge, a recording tiered to S3 keeps its object and `/frames` still serves it. Fix there too (4.0.1 or 4.1).
- S3 request signing is not verified by the test stand-in (moto does not check signatures); try it once against real S3 or MinIO before relying on it.
- Logs go to stdout as JSON, not `/var/log/seyalrun/*.jsonl`.
- Canonical JSON matches Python for floats, ASCII escapes and key order.
- Deliberate divergence from Python: non-admin reads fail closed (403, or row hidden in lists) when terminal-service session info is unavailable. Python fails open; fix it there too.
- `list_recordings` still calls terminal-service once per row (same as Python).
