#!/bin/bash
set -euo pipefail

# Builds and installs qontain binary.
# Run from repo root: ./start.sh

RED='\033[0;31m'
GREEN='\033[0;32m'
NC='\033[0m'

info() { echo -e "${GREEN}[qontain]${NC} $1"; }
error() { echo -e "${RED}[qontain]${NC} $1"; exit 1; }

INSTALL_DIR="${INSTALL_DIR:-$HOME/.local/bin}"

main() {
    info "Building qontain..."

    if ! command -v cargo >/dev/null; then
        error "Rust toolchain required. Install from https://rustup.rs"
    fi

    # Must be run from repo root
    if [ ! -f "Cargo.toml" ] || ! grep -q 'name = "qontain"' Cargo.toml; then
        error "Run this script from the qontain repo root"
    fi

    # Check if libkrun is available
    local features=""
    if pkg-config --exists libkrun 2>/dev/null; then
        features="--features krun"
        info "libkrun detected — building with microVM support"
    else
        info "libkrun not found — building without microVM support (stub mode)"
        info "Run ./setup.sh to install libkrun for full isolation"
    fi

    info "Compiling release binary..."
    cargo build --release $features

    # Install binary
    mkdir -p "$INSTALL_DIR"
    cp target/release/qontain "$INSTALL_DIR/qontain"
    chmod +x "$INSTALL_DIR/qontain"

    info "Installed to $INSTALL_DIR/qontain"

    # Check PATH
    if ! echo "$PATH" | grep -q "$INSTALL_DIR"; then
        info "Add to your PATH:"
        info "  export PATH=\"$INSTALL_DIR:\$PATH\""
    fi

    echo ""
    info "Done! Run 'qontain --help' to get started."
}

main "$@"
