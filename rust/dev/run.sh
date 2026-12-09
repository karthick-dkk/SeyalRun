#!/bin/bash
# Run a command in the dev container on a copy of core/ (no frontend), nothing touches the host.
#   rust/dev/run.sh '<shell commands, cwd = /work/core>'   ; generated crates persist in volume sr-work
set -euo pipefail
cd "$(dirname "$0")/../.."
docker run --rm -v "$PWD":/src:ro -v sr-cache:/cache -v "$PWD/rust":/rustsrc:ro -v "$PWD/rust/parity/units":/units -v sr-work:/work seyalrun-rust-dev bash -c "
 W=/work/${WORKNAME:-default}; mkdir -p \$W/core && cd /src/core && tar cf - --exclude=services/frontend --exclude=__pycache__ . | tar xf - -C \$W/core
 cd \$W/core && $1"
