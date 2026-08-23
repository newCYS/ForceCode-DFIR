#!/usr/bin/env bash
# Run once, from anywhere, after cloning/copying this repo into WSL Kali:
#   bash script/install-forcecode-cli.sh
#
# This symlinks bin/ForceCode onto your PATH so you can just type `ForceCode` from any
# directory in WSL. It does not modify opencode's own bin/opencode launcher — that one is
# left alone for when you eventually publish/build real platform binaries (see bin/ForceCode's
# own comment header for why they're different).
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LAUNCHER="$REPO_DIR/bin/ForceCode"

chmod +x "$LAUNCHER"

TARGET_DIR="$HOME/.local/bin"
mkdir -p "$TARGET_DIR"
ln -sf "$LAUNCHER" "$TARGET_DIR/ForceCode"
ln -sf "$LAUNCHER" "$TARGET_DIR/forcecode"
echo "Linked: $TARGET_DIR/ForceCode -> $LAUNCHER"
echo "Linked: $TARGET_DIR/forcecode -> $LAUNCHER"

for RC in "$HOME/.bashrc" "$HOME/.zshrc"; do
  if [ -f "$RC" ]; then
    if ! grep -q 'HOME/\.local/bin' "$RC" 2>/dev/null; then
      echo "" >> "$RC"
      echo '# Added by ForceCode installer' >> "$RC"
      echo 'export PATH="$HOME/.local/bin:$HOME/.bun/bin:$PATH"' >> "$RC"
      echo "Added PATH configuration to $RC"
    fi
  fi
done

echo ""
echo "Done. You can now run: ForceCode or forcecode"
