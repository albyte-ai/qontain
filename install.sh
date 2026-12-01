#!/bin/sh
# Install qontain from a GitHub release.
#
#   curl -fsSL https://raw.githubusercontent.com/albyte-ai/qontain/main/install.sh | sh
#   sh install.sh --help
#
# Downloads the release archive for this OS and architecture, checks it
# against the release's SHA256SUMS, and installs qontain and qontain-guest
# to ~/.local/bin. It never edits shell startup files and uses sudo only for
# --microvm on Linux, which builds libkrun. See INSTALL.md.
set -eu

REPO=albyte-ai/qontain
# Pinned microVM dependencies, the same as in scripts/build-from-source.sh
# (scripts/test-install.sh checks that they match).
LIBKRUNFW_VERSION=v5.6.2
LIBKRUNFW_SHA256_x86_64=016c32ddb2a28aa300382cab33352d63a41a901eb36ee8d1ca24b389791c8b91
LIBKRUNFW_SHA256_aarch64=dea7905a167eee17d482200ea2fe15871aceb293b0674ac825ed7ae69759399f
LIBKRUN_VERSION=v1.19.7
LIBKRUN_COMMIT=43b2f5aadeebb90f42053c9df2ec8b16583e554f
MACOS_LIBKRUN_VERSION=v1.19.8
MACOS_LIBKRUNFW_VERSION=v5.6.4
# The Linux microVM build is linked on a glibc 2.34 system.
MICROVM_GLIBC_FLOOR=2.34

usage() {
  cat << EOF
Install qontain from a GitHub release.

Usage: install.sh [options]

Options:
  --version vX.Y.Z     install this release (default: the latest)
  --microvm            also install microVM support (default on macOS; on
                       Linux it builds libkrun from source, which needs sudo)
  --no-microvm         Linux: only the namespace sandbox (the default there)
  --verify-provenance  also check the archive's build attestation (needs gh)
  --dry-run            print what would be done, change nothing
  --uninstall          remove qontain and qontain-guest from the install dir
  --from-source        build from this clone instead (scripts/build-from-source.sh)
  -h, --help           show this help

Environment:
  QONTAIN_INSTALL_DIR    where to install (default: ~/.local/bin)
  QONTAIN_VERSION        same as --version
  QONTAIN_DOWNLOAD_BASE  release download base URL
                         (default: https://github.com/$REPO/releases)
  QONTAIN_ALLOW_LIBKRUN_VERSION  macOS: accept this Homebrew libkrun version

Details: https://github.com/$REPO/blob/main/INSTALL.md
EOF
}

if [ -t 1 ]; then
  say() { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
else
  say() { printf '==> %s\n' "$*"; }
fi
die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}
have() { command -v "$1" > /dev/null 2>&1; }
# In a dry run, say what a command would do instead of doing it.
run() {
  if [ "$dry_run" = 1 ]; then
    say "would run: $*"
  else
    "$@"
  fi
}

version=${QONTAIN_VERSION:-}
microvm=
provenance=0
dry_run=0
uninstall=0
from_source=0
while [ $# -gt 0 ]; do
  case $1 in
    --version)
      [ $# -ge 2 ] || die "--version needs a value, such as v0.1.0"
      version=$2
      shift
      ;;
    --version=*) version=${1#*=} ;;
    --microvm) microvm=1 ;;
    --no-microvm) microvm=0 ;;
    --verify-provenance) provenance=1 ;;
    --dry-run) dry_run=1 ;;
    --uninstall) uninstall=1 ;;
    --from-source) from_source=1 ;;
    -h | --help)
      usage
      exit 0
      ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac
  shift
done

if [ -n "$version" ]; then
  case $version in
    v*) ;;
    *) version=v$version ;;
  esac
  case $version in
    *[!0-9A-Za-z.+-]* | v | v[!0-9]*) die "not a release version: $version (expected vX.Y.Z)" ;;
  esac
fi

[ -n "${HOME:-}" ] || [ -n "${QONTAIN_INSTALL_DIR:-}" ] || die "HOME is not set; set QONTAIN_INSTALL_DIR"
install_dir=${QONTAIN_INSTALL_DIR:-$HOME/.local/bin}
case $install_dir in
  /*) ;;
  *) install_dir=$(pwd)/$install_dir ;;
esac
install_dir=${install_dir%/}

if [ "${QONTAIN_TEST_UID:-$(id -u)}" = 0 ] && [ -z "${QONTAIN_INSTALL_DIR:-}" ]; then
  die "refusing to run as root: qontain installs per user, to ~/.local/bin, without root. To install for all users, name the directory: QONTAIN_INSTALL_DIR=/usr/local/bin sh install.sh"
fi

if [ "$from_source" = 1 ]; then
  case $0 in
    */*) src_dir=${0%/*} ;;
    *) src_dir=. ;;
  esac
  build=$src_dir/scripts/build-from-source.sh
  [ -f "$build" ] && [ -f "$src_dir/Cargo.toml" ] \
    || die "--from-source builds from a clone: git clone https://github.com/$REPO && cd qontain && ./install.sh --from-source"
  have bash || die "--from-source needs bash"
  set --
  [ "$microvm" = 0 ] && set -- --no-microvm
  if [ "$dry_run" = 1 ]; then
    say "would run: QONTAIN_INSTALL_DIR=$install_dir bash $build $*"
    exit 0
  fi
  QONTAIN_INSTALL_DIR=$install_dir
  export QONTAIN_INSTALL_DIR
  exec bash "$build" "$@"
fi

if [ "$uninstall" = 1 ]; then
  removed=0
  for bin in qontain qontain-guest; do
    if [ -e "$install_dir/$bin" ] || [ -L "$install_dir/$bin" ]; then
      run rm -f "$install_dir/$bin"
      [ "$dry_run" = 1 ] || say "removed $install_dir/$bin"
      removed=1
    fi
  done
  [ "$removed" = 1 ] || say "no qontain in $install_dir; nothing to remove"
  say "left in place: agent state in ~/.qontain, and libkrun if --microvm installed it (see INSTALL.md)"
  exit 0
fi

os=${QONTAIN_TEST_UNAME_S:-$(uname -s)}
arch=${QONTAIN_TEST_UNAME_M:-$(uname -m)}
from_source_hint="build from source instead: https://github.com/$REPO/blob/main/INSTALL.md#building-from-source"
case $os in
  Linux)
    case $arch in
      x86_64 | amd64) arch=x86_64 ;;
      aarch64 | arm64) arch=aarch64 ;;
      *) die "no qontain release for Linux on $arch (there are x86_64 and aarch64 builds); $from_source_hint" ;;
    esac
    target=$arch-unknown-linux-gnu
    if [ -z "${QONTAIN_TEST_UNAME_S:-}" ] && ldd --version 2>&1 | grep -qi musl; then
      die "this Linux uses musl libc, and the release binaries need glibc 2.17 or newer; $from_source_hint"
    fi
    microvm=${microvm:-0}
    ;;
  Darwin)
    # A shell under Rosetta reports x86_64 on Apple Silicon.
    if [ "$arch" = x86_64 ] && [ -z "${QONTAIN_TEST_UNAME_M:-}" ] \
      && [ "$(sysctl -n sysctl.proc_translated 2> /dev/null || echo 0)" = 1 ]; then
      arch=arm64
    fi
    [ "$arch" = arm64 ] \
      || die "no qontain release for macOS on $arch: microVMs need Apple Silicon. The docker backend builds from source: https://github.com/$REPO/blob/main/INSTALL.md#building-from-source"
    target=aarch64-apple-darwin
    [ "${microvm:-1}" = 1 ] \
      || die "the macOS release runs agents in microVMs only, so it needs libkrun; for the docker backend, build from source: ./install.sh --from-source --no-microvm"
    microvm=1
    ;;
  *) die "no qontain release for $os; qontain runs on Linux and macOS" ;;
esac

if [ "$os" = Linux ] && [ "$microvm" = 1 ]; then
  prefix=qontain-microvm-
else
  prefix=qontain-
fi
base=${QONTAIN_DOWNLOAD_BASE:-https://github.com/$REPO/releases}
base=${base%/}
if [ -n "$version" ]; then
  release_url=$base/download/$version
  want_name=$prefix${version#v}-$target.tar.gz
else
  release_url=$base/latest/download
  want_name=
fi

fetch() { # url file
  case $1 in
    https://*)
      if have curl; then
        curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "$2" "$1"
      elif have wget; then
        wget --https-only -q -O "$2" "$1"
      else
        die "needs curl or wget to download"
      fi
      ;;
    *)
      have curl || die "needs curl to download from $1"
      curl -fsSL -o "$2" "$1"
      ;;
  esac
}

sha256_of() { # file
  if have sha256sum; then
    sha256sum "$1" | awk '{print $1}'
  elif have shasum; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    return 1
  fi
}

# Fail unless Homebrew installed the tested version of a formula (a
# revision suffix such as 1.19.8_1 is the same upstream version).
check_brew_version() { # formula tested-version also-accepted
  got=$(brew list --versions "$1" | awk '{print $NF}')
  case ${got%%_*} in
    "$2") ;;
    "") die "brew did not install $1" ;;
    *)
      if [ -n "$3" ] && [ "${got%%_*}" = "$3" ]; then
        say "note: using $1 $got, not the tested $2 (QONTAIN_ALLOW_LIBKRUN_VERSION)"
      elif [ "$1" = libkrun ]; then
        die "Homebrew installed $1 $got, but qontain is tested with $2. Install $1 $2 (for example with brew extract into a local tap), or accept $got with QONTAIN_ALLOW_LIBKRUN_VERSION=${got%%_*}"
      else
        die "Homebrew installed $1 $got, but qontain is tested with $2. Install $1 $2 (for example with brew extract into a local tap)"
      fi
      ;;
  esac
}

install_libkrun_macos() {
  have brew || die "microVMs on macOS need libkrun from Homebrew: install Homebrew (https://brew.sh) and rerun"
  say "installing libkrun from Homebrew core"
  run brew install homebrew/core/libkrun \
    || die "brew install libkrun failed; if libkrun is installed from another tap (such as slp/krun), run: brew uninstall libkrun libkrunfw, then rerun"
  [ "$dry_run" = 1 ] && return
  check_brew_version libkrun "${MACOS_LIBKRUN_VERSION#v}" "${QONTAIN_ALLOW_LIBKRUN_VERSION:-}"
  check_brew_version libkrunfw "${MACOS_LIBKRUNFW_VERSION#v}" ""
}

ldconfig_p() {
  ldconfig -p 2> /dev/null || /sbin/ldconfig -p 2> /dev/null || true
}

glibc_at_least() { # version
  libc=$(getconf GNU_LIBC_VERSION 2> /dev/null | awk '{print $2}')
  [ -n "$libc" ] || return 1
  printf '%s\n%s\n' "$1" "$libc" | sort -c -t. -k1,1n -k2,2n 2> /dev/null
}

# Builds the pinned libkrun and installs it with the pinned prebuilt
# libkrunfw under /usr/local, as scripts/build-from-source.sh does.
install_libkrun_linux() {
  if ldconfig_p | grep -q 'libkrun\.so\.1 '; then
    have_krun=$(PKG_CONFIG_PATH="/usr/local/lib64/pkgconfig:/usr/local/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}" \
      pkg-config --modversion libkrun 2> /dev/null || echo unknown)
    say "libkrun already installed ($have_krun)"
    [ "$have_krun" = "${LIBKRUN_VERSION#v}" ] \
      || say "note: qontain is tested with libkrun ${LIBKRUN_VERSION#v}; this host has $have_krun"
    return
  fi
  case $arch in
    x86_64) want_sum=$LIBKRUNFW_SHA256_x86_64 ;;
    aarch64) want_sum=$LIBKRUNFW_SHA256_aarch64 ;;
  esac
  # libkrun is Rust; the installer does not install a toolchain itself.
  have cargo || die "libkrun is not installed, and building it needs a Rust toolchain (https://rustup.rs); install one and rerun, or install libkrun ${LIBKRUN_VERSION#v} and libkrunfw ${LIBKRUNFW_VERSION#v} yourself"
  say "libkrun is not installed. Building libkrun ${LIBKRUN_VERSION#v} and installing it with libkrunfw ${LIBKRUNFW_VERSION#v} under /usr/local"
  if [ "$(id -u)" = 0 ]; then
    sudo=
  else
    have sudo || die "installing libkrun system-wide needs sudo, which is not installed"
    sudo=sudo
    say "this uses sudo to install build packages, write /usr/local and /etc/ld.so.conf.d/qontain-libkrun.conf, and run ldconfig"
  fi
  # Any curl will do; asking for the full one where curl-minimal is
  # installed is a package conflict that stops dnf.
  curl_pkg=
  have curl || curl_pkg=curl
  if have dnf; then
    # shellcheck disable=SC2086 # curl_pkg is empty or one word
    run $sudo dnf install -y -q git gcc make clang clang-devel llvm-devel glibc-static \
      libcap-ng-devel patchelf tar gzip pkgconf-pkg-config $curl_pkg
  elif have apt-get; then
    run $sudo apt-get update -qq
    # shellcheck disable=SC2086
    run $sudo apt-get install -y -qq git gcc make clang libclang-dev llvm-dev libc6-dev \
      libcap-ng-dev patchelf tar gzip pkg-config $curl_pkg
  else
    die "no dnf or apt-get; install libkrun ${LIBKRUN_VERSION#v} and libkrunfw ${LIBKRUNFW_VERSION#v} yourself, then rerun with --microvm"
  fi
  krunfw_url=https://github.com/containers/libkrunfw/releases/download/$LIBKRUNFW_VERSION/libkrunfw-$arch.tgz
  if [ "$dry_run" = 1 ]; then
    say "would download $krunfw_url, check it against SHA256 $want_sum and unpack it into /usr/local"
    say "would build libkrun $LIBKRUN_VERSION (commit $LIBKRUN_COMMIT) and install it into /usr/local"
    return
  fi
  krun_tmp=$tmp/libkrun-build
  mkdir "$krun_tmp"
  say "installing libkrunfw $LIBKRUNFW_VERSION (prebuilt guest kernel)"
  fetch "$krunfw_url" "$krun_tmp/krunfw.tgz"
  [ "$(sha256_of "$krun_tmp/krunfw.tgz")" = "$want_sum" ] \
    || die "libkrunfw-$arch.tgz does not match its pinned SHA256 $want_sum; not installing it"
  $sudo tar xzf "$krun_tmp/krunfw.tgz" -C /usr/local
  say "building libkrun $LIBKRUN_VERSION"
  git -c advice.detachedHead=false clone -q --depth 1 --branch "$LIBKRUN_VERSION" \
    https://github.com/containers/libkrun.git "$krun_tmp/libkrun"
  got_commit=$(git -C "$krun_tmp/libkrun" rev-parse HEAD)
  [ "$got_commit" = "$LIBKRUN_COMMIT" ] \
    || die "libkrun $LIBKRUN_VERSION is commit $got_commit, not the pinned $LIBKRUN_COMMIT; not building it"
  jobs=$(nproc 2> /dev/null || getconf _NPROCESSORS_ONLN 2> /dev/null || echo 2)
  log=$(mktemp "${TMPDIR:-/tmp}/qontain-libkrun-build.XXXXXX")
  make -C "$krun_tmp/libkrun" -j"$jobs" NET=1 > "$log" 2>&1 \
    || die "libkrun build failed; log: $log"
  $sudo make -C "$krun_tmp/libkrun" install NET=1 PREFIX=/usr/local > /dev/null
  printf '/usr/local/lib64\n/usr/local/lib\n/usr/local/lib/%s-linux-gnu\n' "$arch" \
    | $sudo tee /etc/ld.so.conf.d/qontain-libkrun.conf > /dev/null
  $sudo ldconfig
  rm -f "$log"
}

say "installing qontain ${version:-(latest release)} for $target$([ "$microvm" = 1 ] && echo ', with microVM support') into $install_dir"
if [ "$os" = Linux ] && [ "$microvm" = 1 ] && [ -z "${QONTAIN_TEST_UNAME_S:-}" ] \
  && ! glibc_at_least "$MICROVM_GLIBC_FLOOR"; then
  die "the Linux microVM build needs glibc $MICROVM_GLIBC_FLOOR or newer (this host: $(getconf GNU_LIBC_VERSION 2> /dev/null || echo unknown)); $from_source_hint"
fi

if [ "$dry_run" = 1 ]; then
  say "would download $release_url/SHA256SUMS and the ${want_name:-${prefix}<version>-$target.tar.gz} it lists"
  say "would check the archive's SHA-256 against SHA256SUMS$([ "$provenance" = 1 ] && echo ", and its build provenance with gh attestation verify")"
  if [ "$microvm" = 1 ]; then
    if [ "$os" = Darwin ]; then
      install_libkrun_macos
      say "would sign qontain with the hypervisor entitlement (codesign --sign -)"
    else
      install_libkrun_linux
    fi
  fi
  say "would install qontain and qontain-guest into $install_dir"
  exit 0
fi

tmp=$(mktemp -d "${TMPDIR:-/tmp}/qontain-install.XXXXXX")
staging=0
cleanup() {
  rm -rf "$tmp"
  [ "$staging" = 0 ] || rm -f "$install_dir/.qontain.new.$$" "$install_dir/.qontain-guest.new.$$"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

fetch "$release_url/SHA256SUMS" "$tmp/SHA256SUMS" \
  || die "could not download $release_url/SHA256SUMS; check the version and your network"
# The archive for this target; for the latest release its name carries the
# version, so it is found in SHA256SUMS by its prefix and suffix.
entry=$(awk -v p="$prefix" -v s="-$target.tar.gz" -v want="$want_name" '
  {
    n = $2; sub(/^\*/, "", n)
    if (want != "") { if (n == want) print $1, n; next }
    if (index(n, p) != 1 || length(n) <= length(p) + length(s)) next
    if (substr(n, length(n) - length(s) + 1) != s) next
    v = substr(n, length(p) + 1, length(n) - length(p) - length(s))
    if (v ~ /^[0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z.+-]*$/) print $1, n
  }' "$tmp/SHA256SUMS")
[ -n "$entry" ] || die "the release at $release_url has no ${want_name:-${prefix}<version>-$target.tar.gz}"
[ "$(printf '%s\n' "$entry" | wc -l | tr -d ' ')" = 1 ] || die "SHA256SUMS lists more than one archive for $target"
want_sum=${entry%% *}
name=${entry#* }
case $want_sum in
  *[!0-9a-f]*) die "SHA256SUMS has a malformed checksum for $name" ;;
esac
[ "${#want_sum}" = 64 ] || die "SHA256SUMS has a malformed checksum for $name"
stem=${name%.tar.gz}
got_version=v${stem#"$prefix"}
got_version=${got_version%"-$target"}

say "downloading $name"
if [ "$provenance" = 1 ]; then
  have gh || die "--verify-provenance needs the GitHub CLI (gh): https://cli.github.com"
  [ -n "${GH_TOKEN:-}${GITHUB_TOKEN:-}" ] || gh auth status > /dev/null 2>&1 \
    || die "--verify-provenance needs gh to be logged in: run gh auth login (or set GH_TOKEN), then rerun"
fi
fetch "$release_url/$name" "$tmp/$name" || die "could not download $release_url/$name"
got_sum=$(sha256_of "$tmp/$name") \
  || die "needs sha256sum or shasum to verify the download; nothing was installed"
[ "$got_sum" = "$want_sum" ] \
  || die "checksum mismatch for $name: SHA256SUMS says $want_sum, the download is $got_sum. Nothing was installed."
say "checksum ok ($want_sum)"

if [ "$provenance" = 1 ]; then
  gh attestation verify "$tmp/$name" --repo "$REPO" > /dev/null \
    || die "gh attestation verify failed for $name; nothing was installed"
  say "build provenance ok (built by $REPO's release workflow)"
fi

mkdir "$tmp/x"
tar -xzf "$tmp/$name" -C "$tmp/x"
src=$tmp/x/$stem
for bin in qontain qontain-guest; do
  [ -f "$src/$bin" ] || die "$name has no $stem/$bin; nothing was installed"
done

if [ "$microvm" = 1 ]; then
  if [ "$os" = Darwin ]; then
    install_libkrun_macos
    [ -f "$src/qontain.entitlements" ] || die "$name has no qontain.entitlements; nothing was installed"
    have codesign || die "needs codesign (Xcode Command Line Tools: xcode-select --install)"
    say "signing qontain with the hypervisor entitlement"
    codesign --force --sign - --entitlements "$src/qontain.entitlements" "$src/qontain" \
      || die "codesign failed; nothing was installed"
  else
    install_libkrun_linux
    [ -c /dev/kvm ] || say "note: /dev/kvm is missing; isolation: microvm agents will be refused (see INSTALL.md#troubleshooting)"
  fi
fi

mkdir -p "$install_dir" 2> /dev/null || die "cannot create $install_dir; set QONTAIN_INSTALL_DIR to a directory you can write"
[ -w "$install_dir" ] || die "$install_dir is not writable; set QONTAIN_INSTALL_DIR to a directory you can write (this installer does not use sudo for it)"
for bin in qontain qontain-guest; do
  # mv would move the new binary into the directory instead.
  [ ! -d "$install_dir/$bin" ] || die "$install_dir/$bin is a directory; move it away and rerun. Nothing was installed."
done
# Stage next to the target, then rename over it: an atomic replace, and
# macOS kills a signed binary that is rewritten in place.
staging=1
for bin in qontain qontain-guest; do
  cp "$src/$bin" "$install_dir/.$bin.new.$$"
  chmod 755 "$install_dir/.$bin.new.$$"
done
for bin in qontain qontain-guest; do
  mv -f "$install_dir/.$bin.new.$$" "$install_dir/$bin"
done
staging=0

installed=$("$install_dir/qontain" --version 2> /dev/null) || installed="qontain ${got_version#v}"
say "installed $installed to $install_dir"
case ":${PATH:-}:" in
  *":$install_dir:"*) ;;
  *)
    say "$install_dir is not on your PATH. Add it in your shell's startup file, for example:"
    printf '    export PATH="%s:$%s"\n' "$install_dir" PATH
    ;;
esac
if [ "$os" = Linux ] && [ "$microvm" = 0 ]; then
  say "this build has the namespace sandbox; for microVMs, rerun with --microvm"
fi
say "next: run \`qontain doctor\`"
