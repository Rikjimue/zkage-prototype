#!/usr/bin/env bash
# Builds and starts the ZK age demo on Linux or macOS.
#
#   ./start.sh                      local demo on http://localhost:4000-4010
#   ZKAGE_DOMAIN=example.com ./start.sh
#                                   server mode: services on 127.0.0.1, reached
#                                   through an HTTPS proxy (deploy/Caddyfile)
#
# Settings can also go in a .env file next to this script (see
# deploy/zkage.env.example). Needs Node.js 20.19+, npm and Go 1.22+.
set -euo pipefail
cd "$(dirname "$0")"

if [ -f .env ]; then
  set -a; . ./.env; set +a
fi

# Go's official tarball installs to /usr/local/go, which often isn't on PATH
# for services or non-login shells.
for d in /usr/local/go/bin "$HOME/go/bin" "$HOME/.local/bin"; do
  [ -d "$d" ] && case ":$PATH:" in *":$d:"*) ;; *) PATH="$PATH:$d" ;; esac
done
export PATH

fail() { echo "start.sh: $*" >&2; exit 1; }

command -v node >/dev/null || fail "Node.js not found. Install Node.js 22 LTS, e.g. from https://nodejs.org or NodeSource (Ubuntu's apt 'nodejs' is too old)."
command -v npm >/dev/null || fail "npm not found. It comes with Node.js from nodejs.org or NodeSource."
node -e 'const [a,b]=process.versions.node.split(".").map(Number); process.exit(a>20||(a===20&&b>=19)?0:1)' \
  || fail "Node.js $(node --version) is too old; need 20.19 or newer (22 LTS recommended)."
command -v go >/dev/null || fail "Go not found. Install Go 1.22+ from https://go.dev/dl/ (Ubuntu's apt 'golang-go' may be too old)."
gov=$(go env GOVERSION | sed 's/^go//')
[ "$(printf '%s\n1.22\n' "${gov%%[!0-9.]*}" | sort -V | head -1)" = "1.22" ] \
  || fail "Go $gov is too old; need 1.22 or newer."

# node_modules installed on another OS (e.g. copied from Windows) has the
# wrong native binaries (esbuild). Reinstall when the platform changes.
platform="$(uname -sm) node$(node -p 'process.versions.modules')"
if [ ! -d node_modules ] || [ "$(cat node_modules/.zkage-platform 2>/dev/null)" != "$platform" ]; then
  echo "Installing Node dependencies for $platform ..."
  rm -rf node_modules
  npm ci --no-fund --no-audit
  echo "$platform" > node_modules/.zkage-platform
fi

exec node scripts/dev.mjs
