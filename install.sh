#!/usr/bin/env bash
# Build qontain from this checkout and install it.
#
#   ./install.sh                 qontain with microVM support (installs libkrun)
#   ./install.sh --no-microvm    native sandbox only (Linux) or docker backend (macOS)
#
# Installs qontain and its qontain-guest helper to $PREFIX/bin
# (default ~/.local/bin). Linux: Amazon Linux 2023, Fedora, Debian and Ubuntu
# on x86_64 or arm64; libkrun is built from a pinned release, so this asks for
# sudo. macOS: Apple Silicon with Homebrew; libkrun comes from the slp/krun tap.
set -euo pipefail

LIBKRUNFW_VERSION=v5.6.2
LIBKRUN_VERSION=v1.19.7
PREFIX=${PREFIX:-$HOME/.local}
microvm=1
[ "${1:-}" = --no-microvm ] && microvm=0

say() { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

cd "$(dirname "$0")"
[ -f Cargo.toml ] && grep -q '^name = "qontain"' Cargo.toml || die "run this from the qontain repository"
command -v cargo > /dev/null || die "needs Rust: https://rustup.rs"
os=$(uname -s)
arch=$(uname -m)

install_libkrun_linux() {
  if ldconfig -p 2> /dev/null | grep -q 'libkrun\.so\.1 '; then
    say "libkrun already installed"
    return
  fi
  say "installing build dependencies"
  if command -v dnf > /dev/null; then
    sudo dnf install -y -q git gcc make clang clang-devel llvm-devel glibc-static \
      libcap-ng-devel patchelf tar gzip curl pkgconf-pkg-config
  elif command -v apt-get > /dev/null; then
    sudo apt-get update -qq
    sudo apt-get install -y -qq git gcc make clang libclang-dev llvm-dev libc6-dev \
      libcap-ng-dev patchelf tar gzip curl pkg-config
  else
    die "no dnf or apt-get; install libkrun $LIBKRUN_VERSION yourself, or use --no-microvm"
  fi
  local tmp
  tmp=$(mktemp -d)
  say "installing libkrunfw $LIBKRUNFW_VERSION (prebuilt guest kernel)"
  curl -sSfL -o "$tmp/krunfw.tgz" \
    "https://github.com/containers/libkrunfw/releases/download/$LIBKRUNFW_VERSION/libkrunfw-$arch.tgz"
  sudo tar xzf "$tmp/krunfw.tgz" -C /usr/local
  say "building libkrun $LIBKRUN_VERSION"
  git -c advice.detachedHead=false clone -q --depth 1 --branch "$LIBKRUN_VERSION" https://github.com/containers/libkrun.git "$tmp/libkrun"
  make -C "$tmp/libkrun" -j"$(nproc)" NET=1 > "$tmp/libkrun-build.log" 2>&1 \
    || die "libkrun build failed; log: $tmp/libkrun-build.log"
  sudo make -C "$tmp/libkrun" install NET=1 PREFIX=/usr/local > /dev/null
  printf '/usr/local/lib64\n/usr/local/lib\n/usr/local/lib/%s-linux-gnu\n' "$arch" \
    | sudo tee /etc/ld.so.conf.d/qontain-libkrun.conf > /dev/null
  sudo ldconfig
  rm -rf "$tmp"
}

build_guest() { # rust target
  rustup target add "$1" > /dev/null 2>&1 || die "rustup target add $1 failed"
  CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
    cargo build --release -q -p qontain-guest --target "$1"
  cp "target/$1/release/qontain-guest" target/release/qontain-guest
}

export PKG_CONFIG_PATH="/usr/local/lib64/pkgconfig:/usr/local/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
features=()
case "$os" in
  Linux)
    if [ "$microvm" = 1 ]; then
      install_libkrun_linux
      features=(--features krun)
      [ -c /dev/kvm ] || say "note: /dev/kvm is missing; isolation: microvm agents will be refused (QONTAIN_ALLOW_ISOLATION_DOWNGRADE=1 runs them in the namespace sandbox)"
    fi
    say "building qontain"
    cargo build --release -q ${features[@]+"${features[@]}"}
    [ "$microvm" = 1 ] && build_guest "$arch-unknown-linux-musl"
    ;;
  Darwin)
    if [ "$microvm" = 1 ]; then
      [ "$arch" = arm64 ] || die "microVMs on macOS need Apple Silicon; use --no-microvm for the docker backend"
      command -v brew > /dev/null || die "needs Homebrew: https://brew.sh"
      say "installing libkrun from the slp/krun Homebrew tap"
      brew tap slp/krun
      brew install libkrun || die "brew install failed; if Homebrew refused an untrusted tap, run: brew trust slp/krun"
      say "building qontain"
      cargo build --release -q --features krun
      build_guest aarch64-unknown-linux-musl
      say "signing qontain with the hypervisor entitlement"
      codesign --force --sign - --entitlements packaging/macos/qontain.entitlements target/release/qontain
    else
      say "building qontain (docker backend)"
      cargo build --release -q --no-default-features --features docker
    fi
    ;;
  *) die "unsupported OS: $os" ;;
esac

as_owner=()
mkdir -p "$PREFIX/bin" 2> /dev/null || true
[ -w "$PREFIX/bin" ] || as_owner=(sudo)
${as_owner[@]+"${as_owner[@]}"} mkdir -p "$PREFIX/bin"
# Replace rather than overwrite: macOS kills a signed binary rewritten in place.
${as_owner[@]+"${as_owner[@]}"} rm -f "$PREFIX/bin/qontain" "$PREFIX/bin/qontain-guest"
${as_owner[@]+"${as_owner[@]}"} cp target/release/qontain "$PREFIX/bin/"
if [ "$microvm" = 1 ]; then ${as_owner[@]+"${as_owner[@]}"} cp target/release/qontain-guest "$PREFIX/bin/"; fi
say "installed $("$PREFIX/bin/qontain" --version) to $PREFIX/bin"
case ":$PATH:" in
  *":$PREFIX/bin:"*) ;;
  *) say "add it to your PATH: export PATH=\"$PREFIX/bin:\$PATH\"" ;;
esac
