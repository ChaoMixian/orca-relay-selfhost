#!/usr/bin/env bash
# Records golden fixtures from the running TypeScript reference. Requires the
# reference to be installed and built (see install-reference.sh).
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
relay_go="$(cd "$script_dir/../.." && pwd)"

cd "$relay_go"
PARITY_RECORD=1 go test ./parity -run 'TestRecordReferenceFixtures|TestRecordRelayReferenceFixture|TestRecordControlReferenceFixture' -v
