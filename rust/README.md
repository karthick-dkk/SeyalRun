# Rust migration (spike)

Strangler migration: Rust services replace Python ones behind the existing
gateway, one at a time. Same routes, headers, JSON shapes and database;
Alembic keeps owning the schema until the last Python service is gone.

| Crate | Replaces | Status |
|---|---|---|
| `sr-servicetoken` | `core/libs/servicetoken` | done; verifies Python-minted tokens |
| `recording-service` | `core/services/recording-service` | ported incl. S3 tiering, retention, owner on the row (4.1) and the JSONL file log; Dockerfile and `docker-compose.rust.yml` (opt-in) |

## Parity gate
`parity/recording_diff.py` runs the Python and Rust service against one
Postgres and checks: identical digest/size on write, cross-verification of each
other's rows, tamper detection, error bodies, and response key sets.
`parity/recording_s3_diff.py` does the same for S3 tiering with a local S3 stand-in: each service tiers, the other reads. Both need the Python service on 8104 and the Rust one on 8204. `parity/recording_retention.py` checks the S3 purge (`TARGET=http://127.0.0.1:8104` runs it against Python).

Run the Rust one in Docker: `docker compose -f docker-compose.yml -f docker-compose.rust.yml up -d --build recording-service`. The image is 56 MB (distroless, non-root, read-only root filesystem).

## Spike measurements (debug build, Mac, 500 sequential verify calls)
Python p50 10.7 ms / p99 46.6 ms / 23 MB RSS; Rust p50 1.9 ms / p99 3.7 ms / 13 MB RSS.

## Known gaps
- S3 request signing is not verified by the test stand-in (moto does not check signatures); try it once against real S3 or MinIO before relying on it.
- Logs: stdout and `LOG_PATH` (default `/var/log/seyalrun/recording-service.jsonl`) in libs/securelog's shape. Unlike Python it starts without the file if it cannot open it, and it does not run securelog's redaction filter.
- Canonical JSON matches Python for floats, ASCII escapes and key order.
- Non-admin reads fail closed (403, or row hidden in lists) when the owner is unknown, in both services.
- `list_recordings` calls terminal-service only for rows written before 4.1 (and fills them); same as Python.
