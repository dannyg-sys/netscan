#!/usr/bin/env bash
# Build NetScanner.app, install it in /Applications and link the `netscan` CLI into ~/.local/bin.
set -euo pipefail
cd "$(dirname "$0")/.."

./scripts/build-app.sh release
pkill -x NetScanner 2>/dev/null && sleep 1 || true
rm -rf /Applications/NetScanner.app
ditto NetScanner.app /Applications/NetScanner.app
mkdir -p "$HOME/.local/bin"
ln -sfn /Applications/NetScanner.app/Contents/MacOS/netscan "$HOME/.local/bin/netscan"
echo "Installed → /Applications/NetScanner.app   (CLI: ~/.local/bin/netscan)"
