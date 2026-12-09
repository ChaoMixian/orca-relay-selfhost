#!/usr/bin/env bash
# Runs every available parity comparison. The live TypeScript legs skip with an
# explicit reason when the reference is not installed/built; the Go-versus-
# fixture comparisons always run.
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
relay_go="$(cd "$script_dir/../.." && pwd)"

cd "$relay_go"
go test ./parity/... -v
