#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
REQ_FILE="$PROJECT_ROOT/requirements.txt"
OUT_BIN="$PROJECT_ROOT/dist/linux/stealthops"

mkdir -p "$PROJECT_ROOT/dist/linux"
# Never leave a previous build's binary behind: release.ps1 must not mistake it
# for this build's output if anything below fails.
rm -f "$OUT_BIN"

# In WSL with the checkout on a Windows drive (/mnt/c/...), every file PyInstaller
# reads goes through the 9P file server, which has hung builds indefinitely
# (process stuck in p9_client_rpc). Build from a copy of the sources on the
# Linux filesystem instead and copy only the finished binary back.
# STEALTHOPS_BUILD_IN_PLACE=1 builds in the checkout as before.
NATIVE=0
if [ -z "${STEALTHOPS_BUILD_IN_PLACE:-}" ] && grep -qi microsoft /proc/sys/kernel/osrelease 2>/dev/null; then
    case "$(stat -f -c %T "$PROJECT_ROOT" 2>/dev/null)" in
        v9fs|9p|fuseblk|drvfs) NATIVE=1 ;;
    esac
    case "$PROJECT_ROOT" in /mnt/[a-z]/*) NATIVE=1 ;; esac
fi

if [ "$NATIVE" = 1 ]; then
    BUILD_BASE="${STEALTHOPS_BUILD_DIR:-$HOME/stealthops-build}"
    SRC_DIR="$BUILD_BASE/src"
    VENV_DIR="$BUILD_BASE/venv"
    echo "==> Windows-drive checkout: building from $SRC_DIR (Linux filesystem)"
    rm -rf "$SRC_DIR"
    mkdir -p "$SRC_DIR"
    # Only what PyInstaller needs; one read pass over /mnt/c.
    tar -C "$PROJECT_ROOT" --exclude='__pycache__' --exclude='*.pyc' \
        -cf - main.py stealthops requirements.txt | tar -C "$SRC_DIR" -xf -
    REQ_FILE="$SRC_DIR/requirements.txt"
else
    SRC_DIR="$PROJECT_ROOT"
    VENV_DIR="$PROJECT_ROOT/.venv-build-linux"
fi
HASH_FILE="$VENV_DIR/.req_hash"
mkdir -p "$SRC_DIR/dist/linux" "$SRC_DIR/build/linux"

# Create venv only if it doesn't exist
if [ ! -f "$VENV_DIR/bin/python" ]; then
    echo "==> Creating build venv at $VENV_DIR"
    python3 -m venv "$VENV_DIR"
    "$VENV_DIR/bin/pip" install --upgrade pip --quiet
fi

# Reinstall dependencies only when requirements.txt changes or PyInstaller is missing
CURRENT_HASH=$(sha256sum "$REQ_FILE" | cut -d' ' -f1)
STORED_HASH=$(cat "$HASH_FILE" 2>/dev/null || echo "")

if [ "$CURRENT_HASH" != "$STORED_HASH" ] || ! "$VENV_DIR/bin/python" -c "import PyInstaller" 2>/dev/null; then
    echo "==> Installing/updating dependencies"
    "$VENV_DIR/bin/pip" install pyinstaller --quiet
    "$VENV_DIR/bin/pip" install -r "$REQ_FILE" --quiet
    echo "$CURRENT_HASH" > "$HASH_FILE"
else
    echo "==> Dependencies up to date, skipping install"
fi

echo "==> Running PyInstaller"
"$VENV_DIR/bin/pyinstaller" \
  --noconfirm \
  --onefile \
  --name stealthops \
  --distpath "$SRC_DIR/dist/linux" \
  --workpath "$SRC_DIR/build/linux" \
  --specpath "$SRC_DIR/build/linux" \
  --collect-data whois \
  --hidden-import brotli \
  --collect-submodules uvicorn \
  --collect-submodules fastapi \
  --collect-submodules starlette \
  --collect-submodules mcp.server \
  --collect-submodules mcp.shared \
  --collect-submodules mcp.types \
  --collect-submodules mcp.os \
  --collect-submodules mcp_types \
  --hidden-import stealthops.mcp_server \
  --add-data "$SRC_DIR/stealthops/resources:resources" \
  --hidden-import stealthops._version \
  "$SRC_DIR/main.py"

if [ "$NATIVE" = 1 ]; then
    cp "$SRC_DIR/dist/linux/stealthops" "$OUT_BIN.tmp"
    chmod +x "$OUT_BIN.tmp"
    mv -f "$OUT_BIN.tmp" "$OUT_BIN"
fi

echo "Build complete: $OUT_BIN ($("$OUT_BIN" --version))"
