#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="${XDG_BIN_HOME:-$HOME/.local/bin}"
LIB_DIR="${XDG_LIB_HOME:-$HOME/.local/lib}/dev-project"
MODE="link"

usage() {
  cat <<'EOF'
Usage: ./install.sh [--link | --copy | --uninstall]

  --link       Symlink ~/.local/bin/dev-project to this repo (default; ideal for git-tracked dev/DR)
  --copy       Copy files into ~/.local/bin and ~/.local/lib/dev-project
  --uninstall  Remove installed binaries/symlinks
EOF
}

case "${1:-}" in
  ""|--link)
    MODE="link"
    ;;
  --copy)
    MODE="copy"
    ;;
  --uninstall)
    rm -f "$BIN_DIR/dev-project"
    rm -rf "$LIB_DIR"
    echo "Uninstalled dev-project from $BIN_DIR and $LIB_DIR"
    exit 0
    ;;
  -h|--help)
    usage
    exit 0
    ;;
  *)
    usage >&2
    exit 1
    ;;
esac

mkdir -p "$BIN_DIR" "$(dirname "$LIB_DIR")"
chmod +x "$REPO_DIR/bin/dev-project" "$REPO_DIR/lib/cli.py"

if [[ "$MODE" == "link" ]]; then
  rm -rf "$BIN_DIR/dev-project" "$LIB_DIR"
  ln -s "$REPO_DIR/bin/dev-project" "$BIN_DIR/dev-project"
  ln -s "$REPO_DIR/lib" "$LIB_DIR"
  echo "Linked $BIN_DIR/dev-project -> $REPO_DIR/bin/dev-project"
  echo "Linked $LIB_DIR -> $REPO_DIR/lib"
else
  rm -rf "$BIN_DIR/dev-project" "$LIB_DIR"
  install -Dm755 "$REPO_DIR/bin/dev-project" "$BIN_DIR/dev-project"
  cp -r "$REPO_DIR/lib" "$LIB_DIR"
  echo "Installed dev-project into $BIN_DIR and $LIB_DIR"
fi

echo ""
echo "Tip: add \`alias dev='dev-project'\` (or a shell cd wrapper with \`dev --print-path\`) to your ~/.bashrc or ~/.zshrc."
