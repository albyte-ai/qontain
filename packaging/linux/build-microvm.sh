#!/usr/bin/env bash
# Build the Linux release binary with microVM support (--features krun).
# The release workflow runs this as root in an AlmaLinux 9 container, so the
# binary needs glibc 2.34 or newer, and links against the libkrun that
# install.sh pins (install.sh --microvm builds the same one on the host):
#
#   docker run --rm -v "$PWD:/src" -w /src almalinux:9@sha256:... \
#     packaging/linux/build-microvm.sh <out-dir>
#
# <out-dir> receives qontain.
set -euo pipefail

RUSTUP_VERSION=1.29.3
RUSTUP_SHA256_x86_64=b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55
RUSTUP_SHA256_aarch64=9f608c142e0e38a78957d0661ba1dfaf0b6fb37184cfaa4b9a0aa57af6184282
BUILD_LOG_TAIL_LINES=50

die() { printf 'error: %s\n' "$*" >&2; exit 1; }
usage_error() { printf '%s\n' "$*" >&2; exit 2; }

[ $# -eq 1 ] || usage_error "usage: packaging/linux/build-microvm.sh <out-dir>"
out=$1
{ [ -f install.sh ] && [ -f Cargo.toml ]; } || usage_error "run this from the repository root"
eval "$(grep -E '^(LIBKRUN_VERSION|LIBKRUN_COMMIT|MICROVM_GLIBC_FLOOR)=' install.sh)"
arch=$(uname -m)
case "$arch" in
  x86_64) rustup_sha256=$RUSTUP_SHA256_x86_64 ;;
  aarch64) rustup_sha256=$RUSTUP_SHA256_aarch64 ;;
  *) usage_error "unsupported architecture $arch" ;;
esac

glibc=$(getconf GNU_LIBC_VERSION | awk '{print $2}')
[ "$glibc" = "$MICROVM_GLIBC_FLOOR" ] \
  || die "this system has glibc $glibc; install.sh promises $MICROVM_GLIBC_FLOOR"

echo "--- build dependencies"
# glibc-static is in CRB and patchelf in EPEL.
dnf install -y -q dnf-plugins-core epel-release > /dev/null
dnf config-manager --set-enabled crb
dnf install -y -q git gcc make clang clang-devel llvm-devel glibc-static \
  libcap-ng-devel patchelf tar gzip pkgconf-pkg-config binutils > /dev/null

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
echo "--- Rust (rustup $RUSTUP_VERSION)"
curl --proto '=https' --tlsv1.2 -fsSL -o "$tmp/rustup-init" \
  "https://static.rust-lang.org/rustup/archive/$RUSTUP_VERSION/$arch-unknown-linux-gnu/rustup-init"
echo "$rustup_sha256  $tmp/rustup-init" | sha256sum -c --quiet - \
  || die "rustup-init $RUSTUP_VERSION does not match its pinned SHA256"
chmod 755 "$tmp/rustup-init"
"$tmp/rustup-init" -y -q --profile minimal --default-toolchain stable --no-modify-path
# shellcheck source=/dev/null
. "$HOME/.cargo/env"

echo "--- libkrun $LIBKRUN_VERSION"
git -c advice.detachedHead=false clone -q --depth 1 --branch "$LIBKRUN_VERSION" \
  https://github.com/containers/libkrun.git "$tmp/libkrun"
got=$(git -C "$tmp/libkrun" rev-parse HEAD)
[ "$got" = "$LIBKRUN_COMMIT" ] \
  || die "libkrun $LIBKRUN_VERSION is commit $got, not the pinned $LIBKRUN_COMMIT"
make -C "$tmp/libkrun" -j"$(nproc)" NET=1 > "$tmp/libkrun-build.log" 2>&1 \
  || { tail -n "$BUILD_LOG_TAIL_LINES" "$tmp/libkrun-build.log" >&2; die "libkrun build failed"; }
make -C "$tmp/libkrun" install NET=1 PREFIX=/usr/local > /dev/null

echo "--- qontain --features krun"
PKG_CONFIG_PATH=/usr/local/lib64/pkgconfig:/usr/local/lib/pkgconfig \
  cargo build --release --locked --features krun --target-dir target/microvm
bin=target/microvm/release/qontain
objdump -p "$bin" | grep -q 'NEEDED *libkrun\.so\.1' \
  || die "$bin does not link libkrun.so.1"
newest=$(objdump -T "$bin" | grep -o 'GLIBC_[0-9.]*' | sed 's/GLIBC_//' | sort -t. -k1,1n -k2,2n | tail -1)
echo "needs libkrun.so.1 and glibc $newest"
mkdir -p "$out"
cp "$bin" "$out/qontain"
LD_LIBRARY_PATH=/usr/local/lib64:/usr/local/lib "$out/qontain" --version
