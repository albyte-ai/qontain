#!/bin/bash
set -euo pipefail

# Installs qontain dependencies (libkrun + libkrunfw) for the host platform.
# Usage: ./scripts/install-deps.sh

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

info() { echo -e "${GREEN}[qontain]${NC} $1"; }
warn() { echo -e "${YELLOW}[qontain]${NC} $1"; }
error() { echo -e "${RED}[qontain]${NC} $1"; exit 1; }

OS="$(uname -s)"
ARCH="$(uname -m)"

check_kvm() {
    if [ "$OS" = "Linux" ]; then
        if [ ! -e /dev/kvm ]; then
            error "/dev/kvm not found. KVM is required for microVM isolation.
  - On bare metal: ensure your CPU supports virtualization (VT-x/AMD-V) and it's enabled in BIOS.
  - On a VM: enable nested virtualization on the host.
  - On cloud: use a metal/bare-metal instance type."
        fi
        if [ ! -r /dev/kvm ] || [ ! -w /dev/kvm ]; then
            warn "/dev/kvm exists but is not accessible. Add your user to the 'kvm' group:"
            warn "  sudo usermod -aG kvm \$USER && newgrp kvm"
        fi
    fi
}

install_linux_fedora() {
    info "Detected Fedora/RHEL/CentOS"
    sudo dnf install -y \
        git \
        gcc \
        make \
        patchelf \
        glibc-static \
        libkrunfw \
        libkrun
    info "libkrun installed via dnf"
}

install_linux_ubuntu() {
    info "Detected Ubuntu/Debian"

    if apt-cache show libkrun-dev >/dev/null 2>&1; then
        sudo apt-get update
        sudo apt-get install -y \
            git \
            gcc \
            make \
            patchelf \
            libkrunfw \
            libkrun-dev
        info "libkrun installed via apt"
    else
        warn "libkrun not available in apt repositories. Building from source..."
        install_linux_from_source
    fi
}

install_linux_arch() {
    info "Detected Arch Linux"

    if pacman -Ss libkrun >/dev/null 2>&1; then
        sudo pacman -S --noconfirm libkrun libkrunfw
        info "libkrun installed via pacman"
    else
        warn "libkrun not in pacman repos. Building from source..."
        install_linux_from_source
    fi
}

install_linux_from_source() {
    info "Building libkrunfw from source..."
    local build_dir="/tmp/qontain-deps-build"
    rm -rf "$build_dir"
    mkdir -p "$build_dir"

    # Install build dependencies
    if command -v apt-get >/dev/null; then
        sudo apt-get update
        sudo apt-get install -y git gcc make patchelf flex bison bc libelf-dev libssl-dev
    elif command -v dnf >/dev/null; then
        sudo dnf install -y git gcc make patchelf flex bison bc elfutils-libelf-devel openssl-devel
    fi

    # Build libkrunfw
    cd "$build_dir"
    git clone --depth 1 https://github.com/containers/libkrunfw.git
    cd libkrunfw
    make
    sudo make install
    info "libkrunfw installed"

    # Build libkrun
    cd "$build_dir"
    git clone --depth 1 https://github.com/containers/libkrun.git
    cd libkrun
    make BLK=1 NET=1
    sudo make BLK=1 NET=1 install
    info "libkrun installed"

    # Update library cache
    sudo ldconfig

    # Cleanup
    rm -rf "$build_dir"
}

install_macos() {
    info "Detected macOS ($ARCH)"

    if ! command -v brew >/dev/null; then
        error "Homebrew is required. Install it from https://brew.sh"
    fi

    brew install lld xz

    info "Building libkrunfw from source for macOS..."
    local build_dir="/tmp/qontain-deps-build"
    rm -rf "$build_dir"
    mkdir -p "$build_dir"

    cd "$build_dir"
    git clone --depth 1 https://github.com/containers/libkrunfw.git
    cd libkrunfw
    make
    sudo make install
    info "libkrunfw installed"

    cd "$build_dir"
    git clone --depth 1 https://github.com/containers/libkrun.git
    cd libkrun
    make BLK=1 NET=1
    sudo make BLK=1 NET=1 install
    info "libkrun installed"

    rm -rf "$build_dir"
}

install_rust() {
    if ! command -v cargo >/dev/null; then
        info "Installing Rust toolchain..."
        curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
        source "$HOME/.cargo/env"
    else
        info "Rust toolchain already installed ($(rustc --version))"
    fi
}

verify_installation() {
    info "Verifying installation..."

    local ok=true

    if ! command -v cargo >/dev/null; then
        error "cargo not found"
        ok=false
    fi

    if [ "$OS" = "Linux" ]; then
        if ! ldconfig -p | grep -q libkrun; then
            if [ ! -f /usr/local/lib/libkrun.so ] && [ ! -f /usr/lib/libkrun.so ]; then
                warn "libkrun.so not found in library path"
                ok=false
            fi
        fi
        if ! ldconfig -p | grep -q libkrunfw; then
            if [ ! -f /usr/local/lib/libkrunfw.so ] && [ ! -f /usr/lib/libkrunfw.so ]; then
                warn "libkrunfw.so not found in library path"
                ok=false
            fi
        fi
    elif [ "$OS" = "Darwin" ]; then
        if [ ! -f /usr/local/lib/libkrun.dylib ] && [ ! -f /opt/homebrew/lib/libkrun.dylib ]; then
            warn "libkrun.dylib not found"
            ok=false
        fi
    fi

    if [ "$ok" = true ]; then
        info "All dependencies installed successfully!"
        echo ""
        info "Build qontain with microVM support:"
        info "  cargo build --features krun"
        echo ""
        info "Run an agent:"
        info "  qontain run --file Qontainfile.yaml -d my-agent:v1"
    fi
}

main() {
    echo ""
    info "=== qontain dependency installer ==="
    info "OS: $OS | Arch: $ARCH"
    echo ""

    install_rust

    case "$OS" in
        Linux)
            check_kvm
            if [ -f /etc/fedora-release ] || [ -f /etc/redhat-release ]; then
                install_linux_fedora
            elif [ -f /etc/debian_version ]; then
                install_linux_ubuntu
            elif [ -f /etc/arch-release ]; then
                install_linux_arch
            else
                warn "Unknown Linux distribution. Attempting source build..."
                install_linux_from_source
            fi
            ;;
        Darwin)
            install_macos
            ;;
        *)
            error "Unsupported OS: $OS. qontain requires Linux (KVM) or macOS (HVF)."
            ;;
    esac

    echo ""
    verify_installation
}

main "$@"
