#!/usr/bin/env bash
# Install everything the microVM e2e tests need on a fresh testbed instance:
# build tools, Rust, libkrunfw (prebuilt guest kernel) and libkrun.
# Usage: ./ssm-run.sh "$(cat provision.sh)" 2400
set -euo pipefail

# The pins install.sh and scripts/build-from-source.sh carry. This script
# runs on the instance as a command string, so it cannot read them.
LIBKRUNFW_VERSION=v5.6.2
LIBKRUNFW_SHA256_x86_64=016c32ddb2a28aa300382cab33352d63a41a901eb36ee8d1ca24b389791c8b91
LIBKRUNFW_SHA256_aarch64=dea7905a167eee17d482200ea2fe15871aceb293b0674ac825ed7ae69759399f
LIBKRUN_VERSION=v1.19.7
LIBKRUN_COMMIT=43b2f5aadeebb90f42053c9df2ec8b16583e554f
DNF_LOCK_RETRIES=30
DNF_LOCK_WAIT_SECS=10
BUILD_USER=ec2-user
BUILD_DIR=/tmp/libkrun

die() { printf 'error: %s\n' "$*" >&2; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# A fresh instance runs dnf itself at boot (cloud-init, agent updates), and
# a second dnf fails at once on the rpm lock instead of waiting for it.
dnf_install() {
  local log=$work/dnf.log
  for _ in $(seq "$DNF_LOCK_RETRIES"); do
    dnf install -y -q "$@" > "$log" 2>&1 && return 0
    grep -q "transaction lock" "$log" || { cat "$log" >&2; return 1; }
    sleep "$DNF_LOCK_WAIT_SECS"
  done
  cat "$log" >&2
  return 1
}

# glibc-static: libkrun links its guest init statically.
dnf_install git gcc gcc-c++ make clang clang-devel llvm-devel glibc-devel glibc-static \
  libcap-ng-devel patchelf tar gzip python3 iptables-nft iproute strace > /dev/null

sudo -u "$BUILD_USER" bash -lc 'command -v cargo >/dev/null || curl --proto "=https" -sSf https://sh.rustup.rs | sh -s -- -y -q --profile minimal'

arch=$(uname -m)
case "$arch" in
  x86_64) krunfw_sha256=$LIBKRUNFW_SHA256_x86_64 ;;
  aarch64) krunfw_sha256=$LIBKRUNFW_SHA256_aarch64 ;;
  *) die "no pinned libkrunfw checksum for $arch" ;;
esac
curl --proto '=https' -sSfL -o "$work/krunfw.tgz" \
  "https://github.com/containers/libkrunfw/releases/download/${LIBKRUNFW_VERSION}/libkrunfw-${arch}.tgz"
echo "$krunfw_sha256  $work/krunfw.tgz" | sha256sum -c --quiet - \
  || die "libkrunfw-$arch.tgz does not match its pinned SHA256 $krunfw_sha256"
tar xzf "$work/krunfw.tgz" -C /usr/local

rm -rf "$BUILD_DIR"
git -c advice.detachedHead=false clone -q --depth 1 --branch "$LIBKRUN_VERSION" \
  https://github.com/containers/libkrun.git "$BUILD_DIR"
got_commit=$(git -C "$BUILD_DIR" rev-parse HEAD)
[ "$got_commit" = "$LIBKRUN_COMMIT" ] \
  || die "libkrun $LIBKRUN_VERSION is commit $got_commit, not the pinned $LIBKRUN_COMMIT"
chown -R "$BUILD_USER" "$BUILD_DIR"
sudo -u "$BUILD_USER" bash -lc "cd $BUILD_DIR && make -j\"\$(nproc)\" NET=1 >$BUILD_DIR/build.log 2>&1" \
  || { tail -50 "$BUILD_DIR/build.log" >&2; die "libkrun build failed"; }
make -C "$BUILD_DIR" install NET=1 PREFIX=/usr/local > /dev/null

printf '/usr/local/lib64\n/usr/local/lib\n/usr/local/lib/%s-linux-gnu\n' "$arch" > /etc/ld.so.conf.d/local.conf
ldconfig
ldconfig -p | grep -E 'libkrun(fw)?\.so\.' | sed 's/^/installed: /'
ls -la /dev/kvm
