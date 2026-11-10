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

out=${1:?usage: packaging/linux/build-microvm.sh <out-dir>}
[ -f install.sh ] && [ -f Cargo.toml ] || { echo "run this from the repository root" >&2; exit 2; }
eval "$(grep -E '^(LIBKRUN_VERSION|LIBKRUN_COMMIT|MICROVM_GLIBC_FLOOR)=' install.sh)"
RUSTUP_VERSION=1.29.3
arch=$(uname -m)
case "$arch" in
  x86_64) rustup_sha256=b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55 ;;
  aarch64) rustup_sha256=9f608c142e0e38a78957d0661ba1dfaf0b6fb37184cfaa4b9a0aa57af6184282 ;;
  *) echo "unsupported architecture $arch" >&2; exit 2 ;;
esac

glibc=$(getconf GNU_LIBC_VERSION | awk '{print $2}')
[ "$glibc" = "$MICROVM_GLIBC_FLOOR" ] \
  || { echo "this system has glibc $glibc; install.sh promises $MICROVM_GLIBC_FLOOR" >&2; exit 1; }

echo "--- build dependencies"
# glibc-static is in CRB and patchelf in EPEL.
dnf install -y -q dnf-plugins-core epel-release > /dev/null
dnf config-manager --set-enabled crb
dnf install -y -q git gcc make clang clang-devel llvm-devel glibc-static \
  libcap-ng-devel patchelf tar gzip pkgconf-pkg-config binutils > /dev/null

tmp=$(mktemp -d)
echo "--- Rust (rustup $RUSTUP_VERSION)"
curl --proto '=https' --tlsv1.2 -fsSL -o "$tmp/rustup-init" \
  "https://static.rust-lang.org/rustup/archive/$RUSTUP_VERSION/$arch-unknown-linux-gnu/rustup-init"
echo "$rustup_sha256  $tmp/rustup-init" | sha256sum -c --quiet -
chmod 755 "$tmp/rustup-init"
"$tmp/rustup-init" -y -q --profile minimal --default-toolchain stable --no-modify-path
# shellcheck source=/dev/null
. "$HOME/.cargo/env"

echo "--- libkrun $LIBKRUN_VERSION"
git -c advice.detachedHead=false clone -q --depth 1 --branch "$LIBKRUN_VERSION" \
  https://github.com/containers/libkrun.git "$tmp/libkrun"
got=$(git -C "$tmp/libkrun" rev-parse HEAD)
[ "$got" = "$LIBKRUN_COMMIT" ] \
  || { echo "libkrun $LIBKRUN_VERSION is commit $got, not the pinned $LIBKRUN_COMMIT" >&2; exit 1; }
make -C "$tmp/libkrun" -j"$(nproc)" NET=1 > "$tmp/libkrun-build.log" 2>&1 \
  || { tail -50 "$tmp/libkrun-build.log" >&2; exit 1; }
make -C "$tmp/libkrun" install NET=1 PREFIX=/usr/local > /dev/null

echo "--- qontain --features krun"
PKG_CONFIG_PATH=/usr/local/lib64/pkgconfig:/usr/local/lib/pkgconfig \
  cargo build --release --locked --features krun --target-dir target/microvm
bin=target/microvm/release/qontain
objdump -p "$bin" | grep -q 'NEEDED *libkrun\.so\.1' \
  || { echo "$bin does not link libkrun.so.1" >&2; exit 1; }
newest=$(objdump -T "$bin" | grep -o 'GLIBC_[0-9.]*' | sed 's/GLIBC_//' | sort -t. -k1,1n -k2,2n | tail -1)
echo "needs libkrun.so.1 and glibc $newest"
mkdir -p "$out"
cp "$bin" "$out/qontain"
LD_LIBRARY_PATH=/usr/local/lib64:/usr/local/lib "$out/qontain" --version
