#!/bin/sh
# Cross-platform POSIX installer for holt CLI & holt-mcp (Linux / macOS / WSL / Git Bash).
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/Fracital/holt/main/install.sh | sh
set -eu

REPO_SLUG="${HOLT_REPO_SLUG:-Fracital/holt}"
BRANCH="${HOLT_BRANCH:-main}"
RAW_BASE="${HOLT_GITHUB_RAW:-https://raw.githubusercontent.com}"
RAW_BASE="${RAW_BASE%/}"
HOME_DIR="${HOLT_HOME:-$HOME/.holt}"
BIN_DIR="${HOLT_BIN_DIR:-$HOME/.local/bin}"
MODIFY_PATH=1
if [ "${HOLT_NO_MODIFY_PATH:-0}" = "1" ]; then
  MODIFY_PATH=0
fi
NO_COMPLETIONS=0
if [ "${HOLT_NO_COMPLETIONS:-0}" = "1" ]; then
  NO_COMPLETIONS=1
fi
SOURCE_DIR=""

need_val() {
  if [ "$1" -lt 2 ]; then
    echo "holt install: missing value for $2" >&2
    exit 2
  fi
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --home)
      need_val "$#" "$1"
      HOME_DIR="$2"
      shift 2
      continue
      ;;
    --home=*)
      HOME_DIR="${1#--home=}"
      ;;
    --bin-dir)
      need_val "$#" "$1"
      BIN_DIR="$2"
      shift 2
      continue
      ;;
    --bin-dir=*)
      BIN_DIR="${1#--bin-dir=}"
      ;;
    --source)
      need_val "$#" "$1"
      SOURCE_DIR="$2"
      shift 2
      continue
      ;;
    --source=*)
      SOURCE_DIR="${1#--source=}"
      ;;
    --repo)
      need_val "$#" "$1"
      REPO_SLUG="$2"
      shift 2
      continue
      ;;
    --repo=*)
      REPO_SLUG="${1#--repo=}"
      ;;
    --branch)
      need_val "$#" "$1"
      BRANCH="$2"
      shift 2
      continue
      ;;
    --branch=*)
      BRANCH="${1#--branch=}"
      ;;
    --no-path)
      MODIFY_PATH=0
      ;;
    --no-completions)
      NO_COMPLETIONS=1
      ;;
    --help|-h)
      echo "Usage: install.sh [--home DIR] [--bin-dir DIR] [--source DIR] [--repo OWNER/REPO] [--branch BRANCH] [--no-path] [--no-completions]"
      exit 0
      ;;
    *)
      echo "holt install: unknown argument: $1" >&2
      exit 2
      ;;
  esac
  shift
done

node_is_usable() {
  cand="$1"
  [ -x "$cand" ] || return 1
  major=$("$cand" -p 'parseInt(process.versions.node.split(".")[0], 10)' 2>/dev/null || echo 0)
  [ "$major" -ge 20 ] 2>/dev/null
}

find_node() {
  if [ -n "${HOLT_NODE_BIN:-}" ] && node_is_usable "$HOLT_NODE_BIN"; then
    printf '%s\n' "$HOLT_NODE_BIN"
    return 0
  fi
  if command -v node >/dev/null 2>&1; then
    sys_node="$(command -v node)"
    if node_is_usable "$sys_node"; then
      printf '%s\n' "$sys_node"
      return 0
    fi
  fi
  for cand in "$HOME/.local/opt/node/bin/node" "$HOME/.local/opt"/node-*/bin/node /opt/homebrew/bin/node /usr/local/bin/node; do
    if node_is_usable "$cand"; then
      printf '%s\n' "$cand"
      return 0
    fi
  done
  return 1
}

if ! NODE_BIN="$(find_node)"; then
  echo "holt install: Node.js >= 20 is required but was not found on PATH." >&2
  echo "Install Node.js 20+ (https://nodejs.org, brew install node, or apt/dnf nodejs) and re-run." >&2
  exit 1
fi

TMP_INSTALL=""
cleanup() {
  if [ -n "$TMP_INSTALL" ] && [ -f "$TMP_INSTALL" ]; then
    rm -f "$TMP_INSTALL"
  fi
}
trap cleanup EXIT INT TERM

if [ -n "$SOURCE_DIR" ] && [ -f "$SOURCE_DIR/install.mjs" ]; then
  INSTALLER="$SOURCE_DIR/install.mjs"
else
  TMP_INSTALL="$(mktemp "${TMPDIR:-/tmp}/holt-install.XXXXXX.mjs")"
  curl -fsSL "$RAW_BASE/$REPO_SLUG/$BRANCH/install.mjs" -o "$TMP_INSTALL"
  INSTALLER="$TMP_INSTALL"
fi

# Build positional arguments safely without word splitting.
set -- "$INSTALLER" --home "$HOME_DIR" --bin-dir "$BIN_DIR" --repo "$REPO_SLUG" --branch "$BRANCH"
if [ -n "$SOURCE_DIR" ]; then
  set -- "$@" --source "$SOURCE_DIR"
fi
if [ "$MODIFY_PATH" -eq 0 ]; then
  set -- "$@" --no-path
fi
if [ "$NO_COMPLETIONS" -eq 1 ]; then
  set -- "$@" --no-completions
fi

HOLT_NODE_BIN="$NODE_BIN" "$NODE_BIN" "$@"

if [ "$MODIFY_PATH" -eq 1 ]; then
  case ":${PATH:-}:" in
    *":$BIN_DIR:"*) ;;
    *)
      ESCAPED_BIN="$(printf '%s' "$BIN_DIR" | sed 's/\\/\\\\/g; s/"/\\"/g; s/\$/\\$/g; s/`/\\`/g')"
      EXPORT_LINE="export PATH=\"$ESCAPED_BIN:\$PATH\""
      for rc in "$HOME/.bashrc" "$HOME/.zshrc" "$HOME/.profile"; do
        if [ -f "$rc" ] && ! grep -Fq -- "$BIN_DIR" "$rc" >/dev/null 2>&1; then
          printf '\n# holt\n%s\n' "$EXPORT_LINE" >> "$rc"
        fi
      done
      echo "Added $BIN_DIR to shell PATH config. Restart your shell or run: $EXPORT_LINE"
      ;;
  esac
fi
