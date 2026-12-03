#!/bin/bash
# Compiles the v2 circuit with nargo (Linux/macOS, or WSL on Windows) and runs its tests.
set -euo pipefail
cd "$(dirname "$0")/id_age"
NARGO=${NARGO:-$(command -v nargo || echo "$HOME/.nargo/bin/nargo")}
"$NARGO" --version | head -1
"$NARGO" test
"$NARGO" compile

cp target/id_age.json ../id_age.json
echo "wrote circuits/id_age.json (commit it; npm run build copies it into the wallet)"
