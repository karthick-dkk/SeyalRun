#!/bin/bash
# Bridge, record, build, diff and gate one Python unit against its Rust crate, all in Docker.
#   [KEEP='fn: reason'] rust/dev/port-unit.sh <unit-id e.g. libs/audithash/> <name e.g. audithash> <sr-crate e.g. sr-audithash> [pytest file for --from-tests]
# Inputs kept in rust/parity/units/<name>/: port.rs (wrapper over the sr-* crate), known-diffs.jsonl (optional).
# Outputs written back there: cases.jsonl (the recording the Rust crate must match), gate.txt.
set -euo pipefail
UNIT="$1"; NAME="$2"; CRATE="$3"; TESTS="${4:-}"
cd "$(dirname "$0")/../.."
WORKNAME=$NAME "$PWD/rust/dev/run.sh" "
set -e
C=rust/$NAME-rs; U=/units/$NAME
[ '$NAME' != secrets ] && rm -rf libs/secrets || true   # libs/secrets shadows the stdlib module for the tool's driver
rm -rf \$C; rust-anything bridge . $UNIT --force ${KEEP:+--keep \"$KEEP\"} >/dev/null
sed -i 's#^\[dependencies\]#[dependencies]\n$CRATE = { path = \"/rustsrc/crates/$CRATE\" }#' \$C/Cargo.toml
cp \$U/port.rs \$C/src/port.rs
[ -f \$U/known-diffs.jsonl ] && cp \$U/known-diffs.jsonl \$C/known-diffs.jsonl || true
OPTS=\"${PIN:+--pin-clock} ${COUNT:+--count $COUNT}\"
[ -f \$U/gen_inputs.py ] && python \$U/gen_inputs.py > /tmp/in.jsonl && OPTS=\"\$OPTS --inputs /tmp/in.jsonl\" || true
if [ -n '$TESTS' ]; then rust-anything record \$C \$OPTS --from-tests -- python -m pytest $TESTS -q 2>&1 | tail -4; else rust-anything record \$C \$OPTS 2>&1 | tail -4; fi
rust-anything build \$C 2>&1 | tail -1
cargo fmt --manifest-path \$C/Cargo.toml
N=0; [ -f \$C/known-diffs.jsonl ] && N=\$(wc -l < \$C/known-diffs.jsonl) || true
rust-anything gate \$C --accept-known-diffs \$N 2>&1 | tee \$U/gate.txt | grep -vE '^pass' | tail -15
cp \$C/cases.jsonl \$U/cases.jsonl
"
