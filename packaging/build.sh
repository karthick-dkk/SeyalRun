#!/bin/bash
# Build the bare-metal packages for this machine's architecture into dist/.
#
#   packaging/build.sh <version>          e.g. packaging/build.sh 4.0.0
#
# Needs Docker with BuildKit. To build for the other architecture, run this on a
# machine (or CI runner) of that architecture: nothing is cross-compiled.
set -euo pipefail
VERSION="${1:?usage: $0 <version>}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
mkdir -p dist
# 4.0.0-alpha.1 -> 4.0.0~alpha.1 for the package version: to dpkg and rpm a "~"
# sorts before the release it leads up to, so 4.0.0 later upgrades an alpha
# instead of looking older than it. The UI keeps showing the plain version.
PKG_VERSION="$(printf '%s' "$VERSION" | sed 's/-/~/')"
DOCKER_BUILDKIT=1 docker build -f packaging/Dockerfile --build-arg VERSION="$VERSION" \
  --build-arg PKG_VERSION="$PKG_VERSION" \
  --target out --output "type=local,dest=dist" .
ls -lh dist/
