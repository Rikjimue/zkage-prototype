#!/usr/bin/env bash
# Starts the whole demo. Same as `npm start`, which also works on Windows.
set -euo pipefail
cd "$(dirname "$0")"
[ -d node_modules ] || npm install --no-fund --no-audit
exec node scripts/dev.mjs
