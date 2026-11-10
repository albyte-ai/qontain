#!/usr/bin/env bash
# Install everything the microVM e2e tests need on a fresh testbed instance:
# build tools, Rust, libkrunfw (prebuilt guest kernel) and libkrun.
# Usage: ./ssm-run.sh "$(cat provision.sh)" 2400
set -euo pipefail

LIBKRUNFW_VERSION=v5.6.2

# A fresh instance runs dnf itself at boot (cloud-init, agent updates), and
# a second dnf fails at once on the rpm lock instead of waiting for it.
dnf_install() {
  for _ in $(seq 30); do
    dnf install -y -q "$@" > /tmp/dnf.log 2>&1 && return 0
    grep -q "transaction lock" /tmp/dnf.log || { cat /tmp/dnf.log >&2; return 1; }
    sleep 10
  done
  cat /tmp/dnf.log >&2; return 1
}
LIBKRUN_VERSION=v1.19.7

# glibc-static: libkrun links its guest init statically.
dnf_install git gcc gcc-c++ make clang clang-devel llvm-devel glibc-devel glibc-static \
  libcap-ng-devel patchelf tar gzip python3 iptables-nft iproute strace >/dev/null

sudo -u ec2-user bash -lc 'command -v cargo >/dev/null || curl -sSf https://sh.rustup.rs | sh -s -- -y -q --profile minimal'

arch=$(uname -m)
curl -sSfL -o /tmp/krunfw.tgz \
  "https://github.com/containers/libkrunfw/releases/download/${LIBKRUNFW_VERSION}/libkrunfw-${arch}.tgz"
tar xzf /tmp/krunfw.tgz -C /usr/local

rm -rf /tmp/libkrun
git clone -q --depth 1 --branch "$LIBKRUN_VERSION" https://github.com/containers/libkrun.git /tmp/libkrun
chown -R ec2-user /tmp/libkrun
sudo -u ec2-user bash -lc 'cd /tmp/libkrun && make -j"$(nproc)" NET=1 >/tmp/krun-build.log 2>&1'
make -C /tmp/libkrun install NET=1 PREFIX=/usr/local >/dev/null

printf '/usr/local/lib64\n/usr/local/lib\n/usr/local/lib/%s-linux-gnu\n' "$arch" > /etc/ld.so.conf.d/local.conf
ldconfig
ldconfig -p | grep -E 'libkrun(fw)?\.so\.' | sed 's/^/installed: /'
ls -la /dev/kvm
