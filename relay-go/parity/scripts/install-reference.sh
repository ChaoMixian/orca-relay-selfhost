#!/usr/bin/env bash
# Installs the TypeScript workspace with the pinned pnpm and builds the
# relay-auth reference used by the parity harness.
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cloud="$(cd "$script_dir/../../../cloud" && pwd)"

if ! command -v node >/dev/null 2>&1; then
  echo "node is required (Node >= 24); install Node and retry" >&2
  exit 1
fi
node_major="$(node -p 'process.versions.node.split(".")[0]')"
if [ "$node_major" -lt 24 ]; then
  echo "Node >= 24 is required, found $(node --version)" >&2
  exit 1
fi

pinned="$(node -p 'require(process.argv[1]).packageManager.split("@")[1].split("+")[0]' "$cloud/package.json")"

pnpm=()
resolve_pnpm() {
  if command -v pnpm >/dev/null 2>&1 && pnpm --version >/dev/null 2>&1; then
    if [ "$(pnpm --version)" = "$pinned" ]; then
      pnpm=(pnpm)
      return
    fi
  fi
  # The homebrew/global pnpm may refuse to self-switch to the pinned version
  # (its downloaded native binary is missing). Fall back to the pinned tool's
  # bundled launcher, then to npx.
  local launcher="${PNPM_HOME:-$HOME/.local/share/pnpm}/.tools/pnpm/$pinned/node_modules/pnpm/bin/pnpm.mjs"
  if [ -f "$launcher" ]; then
    pnpm=(node "$launcher")
    return
  fi
  if command -v npx >/dev/null 2>&1; then
    pnpm=(npx --yes "pnpm@$pinned")
    return
  fi
  pnpm=(pnpm)
}
resolve_pnpm

cd "$cloud"
echo "using: ${pnpm[*]} ($("${pnpm[@]}" --version))"
# Package scripts shell out to `pnpm clean`; keep that recursive invocation from
# trying to switch package-manager versions again.
export npm_config_manage_package_manager_versions=false
"${pnpm[@]}" install --frozen-lockfile
"${pnpm[@]}" --filter @orca-cloud/relay-auth build
"${pnpm[@]}" -r --filter "./packages/*" build
"${pnpm[@]}" --filter @orca-cloud/relay build
echo "TypeScript references built:"
echo "  $cloud/apps/relay-auth/dist/index.js"
echo "  $cloud/apps/relay/dist/index.js"
