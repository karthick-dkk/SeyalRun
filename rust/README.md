# Rust migration (spike)

Strangler migration: Rust services replace Python ones behind the existing
gateway, one at a time. Same routes, headers, JSON shapes and database;
Alembic keeps owning the schema until the last Python service is gone.

| Crate | Replaces | Status |
|---|---|---|
| `sr-servicetoken` | `core/libs/servicetoken` | done; verifies Python-minted tokens |
| `recording-service` | `core/services/recording-service` | spike done except S3 tiering and JSONL file log |

## Parity gate
`parity/recording_diff.py` runs the Python and Rust service against one
Postgres and checks: identical digest/size on write, cross-verification of each
other's rows, tamper detection, error bodies, and response key sets.
It needs both services listening (Python on 8104, Rust on 8204).

## Spike measurements (debug build, Mac, 500 sequential verify calls)
Python p50 10.7 ms / p99 46.6 ms / 23 MB RSS; Rust p50 1.9 ms / p99 3.7 ms / 13 MB RSS.

## Known gaps
- S3 tier/read is not ported: tiered recordings return 502, `housekeeping/tier` reports "not routed".
- The retention loop does not yet drive tiering.
- Logs go to stdout as JSON, not `/var/log/seyalrun/*.jsonl`.
- Canonical JSON matches Python for floats, ASCII escapes and key order; integers beyond u64 are not handled.
- Deliberate divergence from Python: non-admin reads fail closed (403, or row hidden in lists) when terminal-service session info is unavailable. Python fails open; fix it there too.
- `list_recordings` still calls terminal-service once per row (same as Python).
