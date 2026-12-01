#!/bin/sh
# Test install.sh against a fake release served from 127.0.0.1 (and file://).
#
#   scripts/test-install.sh          run the installer with sh
#   scripts/test-install.sh dash     ... or with another shell
#
# The release has stub binaries, so nothing is built. The host OS and
# architecture are faked with QONTAIN_TEST_UNAME_S/_M, and brew, codesign,
# ldconfig, gh, sudo and dnf are stubs on PATH, so this runs the same on
# Linux and macOS and never touches the real system.
# check() evaluates its condition, so the variables in it expand there.
# shellcheck disable=SC2016
set -eu

# Quarter seconds to wait for the test server: a cold python3 on a busy
# CI runner takes several seconds to start.
SERVER_START_TRIES=120

shell=${1:-sh}
command -v "$shell" > /dev/null || { echo "no such shell: $shell" >&2; exit 2; }
command -v python3 > /dev/null || { echo "needs python3" >&2; exit 2; }
root=$(cd "$(dirname "$0")/.." && pwd)
installer=$root/install.sh
work=$(mktemp -d "${TMPDIR:-/tmp}/qontain-test-install.XXXXXX")
server=
cleanup() {
  [ -z "$server" ] || kill "$server" 2> /dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
unset QONTAIN_VERSION QONTAIN_INSTALL_DIR QONTAIN_DOWNLOAD_BASE QONTAIN_ALLOW_LIBKRUN_VERSION 2> /dev/null || true

failures=0
pass() { echo "ok   $1"; }
fail() {
  echo "FAIL $1"
  failures=$((failures + 1))
}
sha256() {
  if command -v sha256sum > /dev/null; then sha256sum "$1" | awk '{print $1}'; else shasum -a 256 "$1" | awk '{print $1}'; fi
}

# --- the fake release: v0.1.0 and v0.2.0, the latter also as latest
targets="x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu aarch64-apple-darwin"
stub() { # file text
  printf '#!/bin/sh\necho "%s"\n' "$2" > "$1"
  chmod 755 "$1"
}
pack() { # dir version prefix target label
  stem=$3$2-$4
  mkdir -p "$work/stage/$stem"
  stub "$work/stage/$stem/qontain" "qontain $2$5"
  stub "$work/stage/$stem/qontain-guest" "qontain-guest $2"
  cp "$root/LICENSE-MIT" "$root/LICENSE-APACHE" "$root/NOTICE" "$root/README.md" "$work/stage/$stem/"
  case $4 in
    *-apple-darwin) cp "$root/packaging/macos/qontain.entitlements" "$work/stage/$stem/" ;;
  esac
  tar -C "$work/stage" -czf "$1/$stem.tar.gz" "$stem"
}
release() { # version
  dir=$work/rel/download/v$1
  mkdir -p "$dir"
  for t in $targets; do
    pack "$dir" "$1" qontain- "$t" ""
    case $t in
      *-linux-gnu) pack "$dir" "$1" qontain-microvm- "$t" " (microvm)" ;;
    esac
  done
  cp "$installer" "$dir/install.sh"
  (cd "$dir" && for f in *.tar.gz install.sh; do printf '%s  %s\n' "$(sha256 "$f")" "$f"; done > SHA256SUMS)
}
release 0.1.0
release 0.2.0
mkdir -p "$work/rel/latest"
cp -R "$work/rel/download/v0.2.0" "$work/rel/latest/download"
# A release whose archive does not match SHA256SUMS.
mkdir -p "$work/bad/download"
cp -R "$work/rel/download/v0.2.0" "$work/bad/download/v0.2.0"
mkdir "$work/evil"
pack "$work/evil" 0.2.0 qontain- x86_64-unknown-linux-gnu " (tampered)"
cp "$work/evil/qontain-0.2.0-x86_64-unknown-linux-gnu.tar.gz" "$work/bad/download/v0.2.0/"

python3 -c '
import functools, http.server, sys
class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass
handler = functools.partial(Quiet, directory=sys.argv[1])
server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
print(server.server_address[1], flush=True)
server.serve_forever()
' "$work" > "$work/port" 2> "$work/server.log" &
server=$!
tries=0
while [ ! -s "$work/port" ] && [ "$tries" -lt "$SERVER_START_TRIES" ] && kill -0 "$server" 2>/dev/null; do
  tries=$((tries + 1))
  sleep 0.25
done
[ -s "$work/port" ] || { echo "the test server did not start: $(cat "$work/server.log")" >&2; exit 1; }
url=http://127.0.0.1:$(cat "$work/port")

# --- stubs
mkdir -p "$work/fake/base" "$work/fake/mac" "$work/fake/krun" "$work/fake/nokrun" "$work/fake/gh-ok" "$work/fake/gh-bad"
pin() { sed -n "s/^$1=v//p" "$installer"; }
cat > "$work/fake/mac/brew" << EOF
#!/bin/sh
echo "brew \$*" >> "$work/brew.log"
case "\$1 \$2 \${3:-}" in
  "list --versions libkrun") echo "libkrun $(pin MACOS_LIBKRUN_VERSION)" ;;
  "list --versions libkrunfw") echo "libkrunfw $(pin MACOS_LIBKRUNFW_VERSION)" ;;
esac
EOF
cat > "$work/fake/mac/codesign" << EOF
#!/bin/sh
echo "codesign \$*" >> "$work/codesign.log"
EOF
printf '#!/bin/sh\necho "\tlibkrun.so.1 (libc6,x86-64) => /usr/local/lib64/libkrun.so.1"\n' > "$work/fake/krun/ldconfig"
printf '#!/bin/sh\necho 1.19.7\n' > "$work/fake/krun/pkg-config"
printf '#!/bin/sh\nexit 0\n' > "$work/fake/nokrun/ldconfig"
for tool in sudo dnf apt-get cargo; do
  printf '#!/bin/sh\necho "%s ran: $*" >> "%s/ran.log"\nexit 99\n' "$tool" "$work" > "$work/fake/nokrun/$tool"
done
printf '#!/bin/sh\necho "gh $*" >> "%s/gh.log"\n' "$work" > "$work/fake/gh-ok/gh"
printf '#!/bin/sh\n[ "$1 $2" = "auth status" ] && exit 0\necho "verification failed" >&2\nexit 1\n' > "$work/fake/gh-bad/gh"
mkdir -p "$work/fake/gh-out"
printf '#!/bin/sh\necho "gh $*" >> "%s/gh-out.log"\n[ "$1 $2" = "auth status" ] && exit 1\nexit 0\n' "$work" > "$work/fake/gh-out/gh"
chmod 755 "$work/fake/gh-out/gh"
chmod 755 "$work"/fake/*/*

base_path=$PATH
out=$work/out
# Run a command in the work dir as on Linux x86_64, with HOME in the work
# dir; with_args runs the installer, given VAR=value words, --, its args.
# One PATH only: BSD env (macOS) keeps the first of two PATH= words, GNU
# env the last.
inst_path=
inst() {
  set +e
  cd "$work"
  env HOME="$work/home" PATH="${inst_path:-$work/fake/base:$base_path}" \
    QONTAIN_DOWNLOAD_BASE="$url/rel" QONTAIN_TEST_UNAME_S=Linux QONTAIN_TEST_UNAME_M=x86_64 \
    "$@" > "$out" 2>&1
  # shellcheck disable=SC2034 # read by the conditions check() evaluates
  status=$?
  set -e
}
with_args() { # VAR=value... -- installer args...
  set +e
  vars=
  inst_path=
  while [ $# -gt 0 ] && [ "$1" != -- ]; do
    case $1 in
      PATH=*) inst_path=${1#PATH=} ;;
      *) vars="$vars $1" ;;
    esac
    shift
  done
  [ $# -gt 0 ] && shift
  set -e
  # shellcheck disable=SC2086 # vars is a list of VAR=value words
  inst $vars "$shell" "$installer" "$@"
  inst_path=
}
has() { grep -qF -- "$1" "$out"; }
explain() { sed 's/^/     | /' "$out"; }
check() { # description condition (evaluated)
  if eval "$2"; then pass "$1"; else
    fail "$1"
    explain
  fi
}
nothing_in() { [ ! -e "$1" ] || [ -z "$(ls -A "$1")" ]; }
# shellcheck disable=SC2012 # the names are the test's own fixed files
listing() { ls -A "$1" | tr '\n' ' '; }
fingerprint() { (cd "$1" && cksum ./* | sort); }
installed_version() { "$1/qontain" --version 2> /dev/null; }

echo "--- installing ($shell)"
d=$work/home/.local/bin
with_args --
check "latest release installs to ~/.local/bin" '[ "$status" = 0 ]'
check "latest is v0.2.0" '[ "$(installed_version "$d")" = "qontain 0.2.0" ]'
check "the guest helper is installed" '[ -x "$d/qontain-guest" ]'
check "the installed version is printed" 'has "installed qontain 0.2.0 to $d"'
check "the PATH hint is shown when the dir is not on PATH" 'has "is not on your PATH"'
check "the PATH hint gives the export line" 'has "export PATH=\"$d:\$PATH\""'
check "it points at qontain doctor" 'has "next: run \`qontain doctor\`"'
check "no shell startup file is written" '[ "$(listing "$work/home")" = ".local " ]'
# shellcheck disable=SC2034 # read by the conditions check() evaluates
first=$(fingerprint "$d")

with_args --
check "reinstalling succeeds" '[ "$status" = 0 ]'
check "reinstalling leaves the same files" '[ "$(fingerprint "$d")" = "$first" ]'
check "no staging files are left behind" '[ "$(listing "$d")" = "qontain qontain-guest " ]'

d=$work/pinned
with_args QONTAIN_INSTALL_DIR="$d" -- --version v0.1.0
check "--version v0.1.0 installs v0.1.0" '[ "$status" = 0 ] && [ "$(installed_version "$d")" = "qontain 0.1.0" ]'
with_args QONTAIN_INSTALL_DIR="$d" QONTAIN_VERSION=0.2.0 --
check "QONTAIN_VERSION=0.2.0 (no v) upgrades to v0.2.0" '[ "$status" = 0 ] && [ "$(installed_version "$d")" = "qontain 0.2.0" ]'
with_args QONTAIN_INSTALL_DIR="$d" -- --version=v0.1.0
check "--version=v0.1.0 downgrades" '[ "$status" = 0 ] && [ "$(installed_version "$d")" = "qontain 0.1.0" ]'
with_args QONTAIN_INSTALL_DIR="$d" -- --version v9.9.9
check "a missing release is refused" '[ "$status" != 0 ] && has "could not download"'
check "... and leaves the installed one alone" '[ "$(installed_version "$d")" = "qontain 0.1.0" ]'
with_args QONTAIN_INSTALL_DIR="$d" -- --version '1.0;rm'
check "a malformed version is refused" '[ "$status" != 0 ] && has "not a release version"'

d=$work/piped
inst QONTAIN_INSTALL_DIR="$d" "$shell" -s -- --version v0.1.0 < "$installer"
check "piped into the shell (curl | sh) it installs" '[ "$status" = 0 ] && [ "$(installed_version "$d")" = "qontain 0.1.0" ]'
inst QONTAIN_INSTALL_DIR="$d" "$shell" -s -- --from-source < "$installer"
check "piped, --from-source asks for a clone" '[ "$status" != 0 ] && has "builds from a clone"'

d=$work/onpath
with_args QONTAIN_INSTALL_DIR="$d" PATH="$d:$work/fake/base:$base_path" --
check "no PATH hint when the dir is on PATH" '[ "$status" = 0 ] && ! has "not on your PATH"'

d=$work/fileurl
with_args QONTAIN_INSTALL_DIR="$d" QONTAIN_DOWNLOAD_BASE="file://$work/rel" --
check "installs from a file:// base" '[ "$status" = 0 ] && [ "$(installed_version "$d")" = "qontain 0.2.0" ]'

echo "--- verification"
d=$work/bad-install
with_args QONTAIN_INSTALL_DIR="$d" QONTAIN_DOWNLOAD_BASE="$url/bad" -- --version v0.2.0
check "a checksum mismatch is refused" '[ "$status" != 0 ]'
check "... with a clear error" 'has "checksum mismatch for qontain-0.2.0-x86_64-unknown-linux-gnu.tar.gz"'
check "... and nothing is installed" 'nothing_in "$d"'
d=$work/pinned
with_args QONTAIN_INSTALL_DIR="$d" QONTAIN_DOWNLOAD_BASE="$url/bad" -- --version v0.2.0
check "a mismatch leaves an existing install alone" '[ "$status" != 0 ] && [ "$(installed_version "$d")" = "qontain 0.1.0" ]'
d=$work/blocked
mkdir -p "$d/qontain-guest/in-the-way"
with_args QONTAIN_INSTALL_DIR="$d" --
check "a directory where a binary goes is refused" '[ "$status" != 0 ] && has "$d/qontain-guest is a directory"'
check "... and nothing is installed" '[ "$(listing "$d")" = "qontain-guest " ] && [ "$(listing "$d/qontain-guest")" = "in-the-way " ]'

d=$work/prov
with_args QONTAIN_INSTALL_DIR="$d" PATH="$work/fake/gh-ok:$base_path" -- --verify-provenance
check "--verify-provenance runs gh attestation verify" '[ "$status" = 0 ] && grep -q "gh attestation verify .*qontain-0.2.0-x86_64-unknown-linux-gnu.tar.gz --repo albyte-ai/qontain" "$work/gh.log"'
d=$work/prov-bad
with_args QONTAIN_INSTALL_DIR="$d" PATH="$work/fake/gh-bad:$base_path" -- --verify-provenance
check "a failed attestation is refused and installs nothing" '[ "$status" != 0 ] && has "gh attestation verify failed" && nothing_in "$d"'
d=$work/prov-out
with_args QONTAIN_INSTALL_DIR="$d" PATH="$work/fake/gh-out:$base_path" -- --verify-provenance
check "a gh that is not logged in is refused before the download" '[ "$status" != 0 ] && has "gh auth login" && nothing_in "$d" && ! grep -q "attestation" "$work/gh-out.log"'
with_args QONTAIN_INSTALL_DIR="$d" GH_TOKEN=t PATH="$work/fake/gh-out:$base_path" -- --verify-provenance
check "... but GH_TOKEN counts as logged in" '[ "$status" = 0 ] && grep -q "gh attestation verify" "$work/gh-out.log"'

echo "--- platforms"
d=$work/unsupported
with_args QONTAIN_INSTALL_DIR="$d" QONTAIN_TEST_UNAME_M=riscv64 --
check "Linux riscv64 is refused" '[ "$status" != 0 ] && has "no qontain release for Linux on riscv64" && has "build from source"'
check "... and nothing is installed" 'nothing_in "$d"'
with_args QONTAIN_INSTALL_DIR="$d" QONTAIN_TEST_UNAME_S=Darwin --
check "Intel macOS is refused" '[ "$status" != 0 ] && has "no qontain release for macOS on x86_64"'
with_args QONTAIN_INSTALL_DIR="$d" QONTAIN_TEST_UNAME_S=FreeBSD QONTAIN_TEST_UNAME_M=amd64 --
check "FreeBSD is refused" '[ "$status" != 0 ] && has "no qontain release for FreeBSD"'
check "nothing is installed for any of them" 'nothing_in "$d"'

d=$work/arm
with_args QONTAIN_INSTALL_DIR="$d" QONTAIN_TEST_UNAME_M=arm64 --
check "Linux arm64 gets the aarch64 build" '[ "$status" = 0 ] && has "qontain-0.2.0-aarch64-unknown-linux-gnu.tar.gz"'

d=$work/mac
with_args QONTAIN_INSTALL_DIR="$d" QONTAIN_TEST_UNAME_S=Darwin QONTAIN_TEST_UNAME_M=arm64 PATH="$work/fake/mac:$base_path" --
check "macOS arm64 installs" '[ "$status" = 0 ] && [ "$(installed_version "$d")" = "qontain 0.2.0" ]'
check "... the aarch64-apple-darwin archive" 'has "qontain-0.2.0-aarch64-apple-darwin.tar.gz"'
check "... after brew install homebrew/core/libkrun" 'grep -q "brew install homebrew/core/libkrun" "$work/brew.log"'
check "... and signs qontain with the shipped entitlements" 'grep -q "codesign --force --sign - --entitlements .*/qontain-0.2.0-aarch64-apple-darwin/qontain.entitlements .*/qontain$" "$work/codesign.log"'
with_args QONTAIN_INSTALL_DIR="$work/mac-old" QONTAIN_TEST_UNAME_S=Darwin QONTAIN_TEST_UNAME_M=arm64 \
  PATH="$work/fake/mac:$base_path" -- --version v0.1.0
check "macOS pinned version installs" '[ "$status" = 0 ] && [ "$(installed_version "$work/mac-old")" = "qontain 0.1.0" ]'
with_args QONTAIN_INSTALL_DIR="$work/mac-no" QONTAIN_TEST_UNAME_S=Darwin QONTAIN_TEST_UNAME_M=arm64 \
  PATH="$work/fake/mac:$base_path" -- --no-microvm
check "macOS --no-microvm is refused with a pointer to the source build" '[ "$status" != 0 ] && has "--from-source --no-microvm"'
sed 's/1\.19\.8/1.20.0/' "$work/fake/mac/brew" > "$work/fake/base/brew"
cp "$work/fake/mac/codesign" "$work/fake/base/codesign"
chmod 755 "$work/fake/base/brew" "$work/fake/base/codesign"
with_args QONTAIN_INSTALL_DIR="$work/mac-ver" QONTAIN_TEST_UNAME_S=Darwin QONTAIN_TEST_UNAME_M=arm64 --
check "an untested Homebrew libkrun is refused" '[ "$status" != 0 ] && has "QONTAIN_ALLOW_LIBKRUN_VERSION=1.20.0" && nothing_in "$work/mac-ver"'
with_args QONTAIN_INSTALL_DIR="$work/mac-ver" QONTAIN_TEST_UNAME_S=Darwin QONTAIN_TEST_UNAME_M=arm64 QONTAIN_ALLOW_LIBKRUN_VERSION=1.20.0 --
check "... unless QONTAIN_ALLOW_LIBKRUN_VERSION accepts it" '[ "$status" = 0 ]'
rm -f "$work/fake/base/brew" "$work/fake/base/codesign"

d=$work/microvm
with_args QONTAIN_INSTALL_DIR="$d" PATH="$work/fake/krun:$base_path" -- --microvm
check "Linux --microvm installs the microvm build" '[ "$status" = 0 ] && [ "$(installed_version "$d")" = "qontain 0.2.0 (microvm)" ]'
check "... using the libkrun already there" 'has "libkrun already installed (1.19.7)"'
: > "$work/ran.log"
with_args QONTAIN_INSTALL_DIR="$d" PATH="$work/fake/nokrun:$base_path" -- --microvm --dry-run
check "Linux --microvm without libkrun says it needs sudo" '[ "$status" = 0 ] && has "this uses sudo"'
check "... and in a dry run only says what it would run" 'has "would run: sudo dnf install" && [ ! -s "$work/ran.log" ]'
rm "$work/fake/nokrun/cargo"
no_cargo=$(printf '%s\n' "$base_path" | tr ':' '\n' | while read -r p; do [ -x "$p/cargo" ] || printf '%s:' "$p"; done)
with_args QONTAIN_INSTALL_DIR="$d" PATH="$work/fake/nokrun:${no_cargo%:}" -- --microvm
check "... and without Rust it stops before using sudo" '[ "$status" != 0 ] && has "needs a Rust toolchain" && [ ! -s "$work/ran.log" ]'

echo "--- dry run, uninstall, root"
d=$work/dry
with_args QONTAIN_INSTALL_DIR="$d" -- --dry-run
check "--dry-run succeeds and says what it would do" '[ "$status" = 0 ] && has "would download $url/rel/latest/download/SHA256SUMS" && has "would install"'
check "--dry-run creates nothing" '[ ! -e "$d" ]'
with_args QONTAIN_INSTALL_DIR="$d" -- --from-source --dry-run
check "--from-source --dry-run names the source build" '[ "$status" = 0 ] && has "scripts/build-from-source.sh"'
with_args QONTAIN_INSTALL_DIR="$d" QONTAIN_TEST_UNAME_S=Darwin QONTAIN_TEST_UNAME_M=arm64 PATH="$work/fake/mac:$base_path" -- --dry-run
check "macOS --dry-run would sign" '[ "$status" = 0 ] && has "would run: brew install homebrew/core/libkrun" && has "would sign qontain" && [ ! -e "$d" ]'

d=$work/un
with_args QONTAIN_INSTALL_DIR="$d" --
echo keep > "$d/other-tool"
with_args QONTAIN_INSTALL_DIR="$d" -- --uninstall --dry-run
check "--uninstall --dry-run removes nothing" '[ "$status" = 0 ] && [ -e "$d/qontain" ] && [ -e "$d/qontain-guest" ]'
with_args QONTAIN_INSTALL_DIR="$d" -- --uninstall
check "--uninstall removes qontain and qontain-guest" '[ "$status" = 0 ] && [ ! -e "$d/qontain" ] && [ ! -e "$d/qontain-guest" ]'
check "... and nothing else" '[ "$(ls -A "$d")" = other-tool ]'
with_args QONTAIN_INSTALL_DIR="$d" -- --uninstall
check "--uninstall again is a no-op" '[ "$status" = 0 ] && has "nothing to remove"'

with_args QONTAIN_TEST_UID=0 --
check "root is refused without an explicit QONTAIN_INSTALL_DIR" '[ "$status" != 0 ] && has "refusing to run as root"'
with_args QONTAIN_TEST_UID=0 QONTAIN_INSTALL_DIR="$work/root-dir" --
check "root with an explicit QONTAIN_INSTALL_DIR installs" '[ "$status" = 0 ] && [ -x "$work/root-dir/qontain" ]'
with_args -- --bogus
check "an unknown option is refused" '[ "$status" != 0 ] && has "unknown option: --bogus"'
with_args -- --help
check "--help prints the options" '[ "$status" = 0 ] && has "--verify-provenance" && has "QONTAIN_DOWNLOAD_BASE"'

echo "--- pins"
pins() { grep -E '^(LIBKRUNFW_VERSION|LIBKRUNFW_SHA256_[a-z0-9_]+|LIBKRUN_VERSION|LIBKRUN_COMMIT|MACOS_LIBKRUN_VERSION|MACOS_LIBKRUNFW_VERSION)=' "$1" | sort; }
if [ "$(pins "$installer")" = "$(pins "$root/scripts/build-from-source.sh")" ] && [ -n "$(pins "$installer")" ]; then
  pass "install.sh and scripts/build-from-source.sh pin the same libkrun"
else
  fail "install.sh and scripts/build-from-source.sh pin different libkrun versions"
fi

if [ "$failures" -ne 0 ]; then
  echo "$failures check(s) failed ($shell)" >&2
  exit 1
fi
echo "all checks passed ($shell)"
