#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# ForceCode DFIR - Official Universal Installer
# Usage: curl -fsSL https://raw.githubusercontent.com/newCYS/ForceCode-DFIR/main/install.sh | bash
# ==============================================================================

REPO_URL="https://github.com/newCYS/ForceCode-DFIR.git"
INSTALL_DIR="${FORCECODE_INSTALL_DIR:-$HOME/.forcecode}"
BIN_DIR="${FORCECODE_BIN_DIR:-$HOME/.local/bin}"

# ANSI Colors
CYAN='\033[0;36m'
BLUE='\033[0;34m'
RED='\033[0;31m'
GREEN='\033[0;32m'
BOLD='\033[1m'
NC='\033[0m'

print_banner() {
  echo -e "${CYAN}${BOLD}"
  cat << "EOF"
  ______                   _____          _      
 |  ____|                 / ____|        | |     
 | |__ ___  _ __ ___ ___ | |     ___   __| | ___ 
 |  __/ _ \| '__/ __/ _ \| |    / _ \ / _` |/ _ \
 | | | (_) | | | (_|  __/| |___| (_) | (_| |  __/
 |_|  \___/|_|  \___\___| \_____\___/ \__,_|\___|
EOF
  echo -e "${NC}${BLUE}--- Digital Forensics & Incident Response AI Platform ---${NC}\n"
}

print_banner

echo -e "${BLUE}[*]${NC} Target installation directory: ${BOLD}${INSTALL_DIR}${NC}"
echo -e "${BLUE}[*]${NC} Target binary directory: ${BOLD}${BIN_DIR}${NC}"

# 1. Check prerequisites
echo -e "\n${BLUE}[*]${NC} Checking system requirements..."

for cmd in git curl; do
  if ! command -v "$cmd" &>/dev/null; then
    echo -e "${RED}[-] Error: Required command '$cmd' is not installed.${NC}"
    echo "Please install $cmd and re-run this script."
    exit 1
  fi
done

# 2. Check and install Bun if needed
if ! command -v bun &>/dev/null && [[ ! -x "$HOME/.bun/bin/bun" ]]; then
  echo -e "${CYAN}[*]${NC} Bun runtime not found. Installing Bun..."
  curl -fsSL https://bun.sh/install | bash
  export PATH="$HOME/.bun/bin:$PATH"
fi

if [[ -x "$HOME/.bun/bin/bun" ]]; then
  export PATH="$HOME/.bun/bin:$PATH"
fi

BUN_BIN="$(command -v bun || echo "$HOME/.bun/bin/bun")"
if [[ ! -x "$BUN_BIN" ]]; then
  echo -e "${RED}[-] Error: Failed to find or install Bun.${NC}"
  exit 1
fi
echo -e "${GREEN}[+]${NC} Bun runtime detected: $("$BUN_BIN" --version)"

# 3. Clone or update repository
if [[ -d "$INSTALL_DIR/.git" ]]; then
  echo -e "\n${BLUE}[*]${NC} Existing installation detected. Updating to latest version..."
  cd "$INSTALL_DIR"
  git fetch --all --prune
  git reset --hard origin/main
else
  echo -e "\n${BLUE}[*]${NC} Cloning ForceCode repository into ${INSTALL_DIR}..."
  mkdir -p "$(dirname "$INSTALL_DIR")"
  rm -rf "$INSTALL_DIR"
  git clone "$REPO_URL" "$INSTALL_DIR"
fi

# 4. Install dependencies
echo -e "\n${BLUE}[*]${NC} Installing dependencies via Bun..."
cd "$INSTALL_DIR"
"$BUN_BIN" install

# 5. Create launcher symlinks
echo -e "\n${BLUE}[*]${NC} Configuring launcher binaries..."
mkdir -p "$BIN_DIR"
chmod +x "$INSTALL_DIR/bin/ForceCode"

ln -sf "$INSTALL_DIR/bin/ForceCode" "$BIN_DIR/ForceCode"
ln -sf "$INSTALL_DIR/bin/ForceCode" "$BIN_DIR/forcecode"

# 6. Ensure PATH configuration in shell rc files
ensure_path_in_rc() {
  local rc_file="$1"
  local line='export PATH="$HOME/.local/bin:$HOME/.bun/bin:$PATH"'
  if [[ -f "$rc_file" ]]; then
    if ! grep -q 'HOME/\.local/bin' "$rc_file" 2>/dev/null; then
      echo -e "\n# ForceCode PATH\n$line" >> "$rc_file"
      echo -e "${GREEN}[+]${NC} Added PATH to $rc_file"
    fi
  fi
}

ensure_path_in_rc "$HOME/.bashrc"
ensure_path_in_rc "$HOME/.zshrc"
ensure_path_in_rc "$HOME/.profile"

echo -e "\n${GREEN}${BOLD}================================================================${NC}"
echo -e "${GREEN}${BOLD} [+] ForceCode DFIR has been successfully installed!${NC}"
echo -e "${GREEN}${BOLD}================================================================${NC}"
echo -e "\nTo start ForceCode in your current terminal session:"
echo -e "  ${CYAN}export PATH=\"\$HOME/.local/bin:\$HOME/.bun/bin:\$PATH\"${NC}"
echo -e "  ${BOLD}ForceCode${NC}  or  ${BOLD}forcecode${NC}"
echo -e "\nIn all new terminal sessions, simply run:"
echo -e "  ${BOLD}ForceCode${NC}\n"
