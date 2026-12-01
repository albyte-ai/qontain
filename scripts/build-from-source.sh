#!/usr/bin/env bash
# Build qontain from this checkout and install it (`./install.sh
# --from-source` runs this).
#
#   scripts/build-from-source.sh                qontain with microVM support (installs libkrun)
#   scripts/build-from-source.sh --no-microvm   native sandbox only (Linux) or docker backend (macOS)
#
# Installs qontain and its qontain-guest helper to $QONTAIN_INSTALL_DIR, else
# $bindir (default ~/.local/bin). Linux: Fedora, RHEL-compatible distributions, Debian and Ubuntu
# on x86_64 or arm64; libkrun is built from a pinned release, so this asks for
# sudo. macOS: Apple Silicon with Homebrew; libkrun comes from Homebrew core.
set -euo pipefail

# Pinned upstream artifacts. Bumping a version means updating its pin too:
# the tarball SHA256s are the release assets' digests, the commit is what
# `git ls-remote https://github.com/containers/libkrun refs/tags/<tag>` reports.
# install.sh carries the same pins; scripts/test-install.sh checks they match.
LIBKRUNFW_VERSION=v5.6.2
LIBKRUNFW_SHA256_x86_64=016c32ddb2a28aa300382cab33352d63a41a901eb36ee8d1ca24b389791c8b91
LIBKRUNFW_SHA256_aarch64=dea7905a167eee17d482200ea2fe15871aceb293b0674ac825ed7ae69759399f
LIBKRUN_VERSION=v1.19.7
LIBKRUN_COMMIT=43b2f5aadeebb90f42053c9df2ec8b16583e554f
# macOS takes libkrun and libkrunfw from Homebrew core, which moves on its
# own; the install stops unless it gives the versions below and above
# (QONTAIN_ALLOW_LIBKRUN_VERSION=<version> accepts another libkrun).
MACOS_LIBKRUN_VERSION=v1.19.8
MACOS_LIBKRUNFW_VERSION=v5.6.4
PREFIX=${PREFIX:-$HOME/.local}
bindir=${QONTAIN_INSTALL_DIR:-$PREFIX/bin}

say() { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }
usage() {
  echo "usage: scripts/build-from-source.sh [--no-microvm]"
}

microvm=1
while [ $# -gt 0 ]; do
  case "$1" in
    --no-microvm) microvm=0 ;;
    -h | --help)
      usage
      exit 0
      ;;
    *) die "unknown option: $1 ($(usage))" ;;
  esac
  shift
done

tmp=
cleanup() { [ -z "$tmp" ] || rm -rf "$tmp"; }
trap cleanup EXIT

cd "$(dirname "$0")/.."
{ [ -f Cargo.toml ] && grep -q '^name = "qontain"' Cargo.toml; } || die "run this from the qontain repository"
command -v cargo > /dev/null || die "needs Rust: https://rustup.rs"
os=$(uname -s)
arch=$(uname -m)

install_libkrun_linux() {
  if ldconfig -p 2> /dev/null | grep -q 'libkrun\.so\.1 '; then
    local have
    have=$(pkg-config --modversion libkrun 2> /dev/null || echo unknown)
    say "libkrun already installed ($have)"
    [ "$have" = "${LIBKRUN_VERSION#v}" ] \
      || say "note: qontain is tested with libkrun ${LIBKRUN_VERSION#v}; this host has $have"
    return
  fi
  say "installing build dependencies"
  # Any curl will do; asking for the full one where curl-minimal is
  # installed (some dnf-based distributions) is a package conflict that stops dnf.
  local curl=()
  command -v curl > /dev/null || curl=(curl)
  if command -v dnf > /dev/null; then
    sudo dnf install -y -q git gcc make clang clang-devel llvm-devel glibc-static \
      libcap-ng-devel patchelf tar gzip pkgconf-pkg-config ${curl[@]+"${curl[@]}"}
  elif command -v apt-get > /dev/null; then
    sudo apt-get update -qq
    sudo apt-get install -y -qq git gcc make clang libclang-dev llvm-dev libc6-dev \
      libcap-ng-dev patchelf tar gzip pkg-config ${curl[@]+"${curl[@]}"}
  else
    die "no dnf or apt-get; install libkrun $LIBKRUN_VERSION yourself, or use --no-microvm"
  fi
  local want_sum got_commit
  case "$arch" in
    x86_64) want_sum=$LIBKRUNFW_SHA256_x86_64 ;;
    aarch64) want_sum=$LIBKRUNFW_SHA256_aarch64 ;;
    *) die "no pinned libkrunfw checksum for $arch" ;;
  esac
  tmp=$(mktemp -d)
  local log
  log=$(mktemp "${TMPDIR:-/tmp}/qontain-libkrun-build.XXXXXX")
  say "installing libkrunfw $LIBKRUNFW_VERSION (prebuilt guest kernel)"
  curl -sSfL -o "$tmp/krunfw.tgz" \
    "https://github.com/containers/libkrunfw/releases/download/$LIBKRUNFW_VERSION/libkrunfw-$arch.tgz"
  printf '%s  %s\n' "$want_sum" "$tmp/krunfw.tgz" | sha256sum -c --quiet - > /dev/null 2>&1 \
    || die "libkrunfw-$arch.tgz does not match its pinned SHA256 $want_sum; not installing it"
  sudo tar xzf "$tmp/krunfw.tgz" -C /usr/local
  say "building libkrun $LIBKRUN_VERSION"
  git -c advice.detachedHead=false clone -q --depth 1 --branch "$LIBKRUN_VERSION" https://github.com/containers/libkrun.git "$tmp/libkrun"
  got_commit=$(git -C "$tmp/libkrun" rev-parse HEAD)
  [ "$got_commit" = "$LIBKRUN_COMMIT" ] \
    || die "libkrun $LIBKRUN_VERSION is commit $got_commit, not the pinned $LIBKRUN_COMMIT; not building it"
  make -C "$tmp/libkrun" -j"$(nproc)" NET=1 > "$log" 2>&1 \
    || die "libkrun build failed; log: $log"
  sudo make -C "$tmp/libkrun" install NET=1 PREFIX=/usr/local > /dev/null
  printf '/usr/local/lib64\n/usr/local/lib\n/usr/local/lib/%s-linux-gnu\n' "$arch" \
    | sudo tee /etc/ld.so.conf.d/qontain-libkrun.conf > /dev/null
  sudo ldconfig
  rm -f "$log"
}

# Fail unless Homebrew installed the tested version of a formula (a
# revision suffix such as 1.19.7_1 is the same upstream version).
check_brew_version() { # formula tested-version also-accepted
  local got
  got=$(brew list --versions "$1" | awk '{print $NF}')
  case "${got%%_*}" in
    "$2") ;;
    "") die "brew did not install $1" ;;
    *)
      if [ -n "$3" ] && [ "${got%%_*}" = "$3" ]; then
        say "note: using $1 $got, not the tested $2 (QONTAIN_ALLOW_LIBKRUN_VERSION)"
      else
        die "Homebrew installed $1 $got, but qontain is tested with $2. Install $1 $2 (for example with brew extract into a local tap)$([ "$1" = libkrun ] && echo ", or accept $got with QONTAIN_ALLOW_LIBKRUN_VERSION=${got%%_*}")"
      fi
      ;;
  esac
}

build_guest() { # rust target
  rustup target add "$1" > /dev/null 2>&1 || die "rustup target add $1 failed"
  CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
    cargo build --release --locked -q -p qontain-guest --target "$1"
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
    cargo build --release --locked -q ${features[@]+"${features[@]}"}
    [ "$microvm" = 1 ] && build_guest "$arch-unknown-linux-musl"
    ;;
  Darwin)
    if [ "$microvm" = 1 ]; then
      [ "$arch" = arm64 ] || die "microVMs on macOS need Apple Silicon; use --no-microvm for the docker backend"
      command -v brew > /dev/null || die "needs Homebrew: https://brew.sh"
      say "installing libkrun from Homebrew"
      brew install homebrew/core/libkrun \
        || die "brew install libkrun failed; if libkrun is installed from another tap (such as slp/krun), run: brew uninstall libkrun libkrunfw, then rerun"
      check_brew_version libkrun "${MACOS_LIBKRUN_VERSION#v}" "${QONTAIN_ALLOW_LIBKRUN_VERSION:-}"
      check_brew_version libkrunfw "${MACOS_LIBKRUNFW_VERSION#v}" ""
      say "building qontain"
      cargo build --release --locked -q --features krun
      build_guest aarch64-unknown-linux-musl
      say "signing qontain with the hypervisor entitlement"
      codesign --force --sign - --entitlements packaging/macos/qontain.entitlements target/release/qontain
    else
      say "building qontain (docker backend)"
      cargo build --release --locked -q --no-default-features --features docker
    fi
    ;;
  *) die "unsupported OS: $os" ;;
esac

as_owner=()
mkdir -p "$bindir" 2> /dev/null || true
[ -w "$bindir" ] || as_owner=(sudo)
${as_owner[@]+"${as_owner[@]}"} mkdir -p "$bindir"
# Stage next to the target, then rename over it: an atomic replace, and
# macOS kills a signed binary that is rewritten in place.
install_bin() { # name
  ${as_owner[@]+"${as_owner[@]}"} cp "target/release/$1" "$bindir/.$1.new.$$"
  ${as_owner[@]+"${as_owner[@]}"} mv -f "$bindir/.$1.new.$$" "$bindir/$1"
}
install_bin qontain
if [ "$microvm" = 1 ]; then
  install_bin qontain-guest
else
  ${as_owner[@]+"${as_owner[@]}"} rm -f "$bindir/qontain-guest"
fi
say "installed $("$bindir/qontain" --version) to $bindir"
case ":$PATH:" in
  *":$bindir:"*) ;;
  *) say "add it to your PATH: export PATH=\"$bindir:\$PATH\"" ;;
esac
