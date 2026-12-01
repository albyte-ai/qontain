# Installing qontain

## Quick install

```sh
curl -fsSL https://raw.githubusercontent.com/albyte-ai/qontain/main/install.sh | sh
```

On Linux, add `--microvm` for microVM support (it builds libkrun, which needs
sudo):

```sh
curl -fsSL https://raw.githubusercontent.com/albyte-ai/qontain/main/install.sh | sh -s -- --microvm
```

Then run `qontain doctor`, which checks what this host can run and says what
to fix.

## What the installer does

1. Detects the OS and architecture and picks the matching release archive.
   It refuses anything else and points to [building from
   source](#building-from-source).
2. Downloads `SHA256SUMS` and the archive from the GitHub release (the latest
   unless you pin a version) into a temporary directory.
3. Checks the archive's SHA-256 against `SHA256SUMS`, with `sha256sum` or
   `shasum`. On a mismatch, or with neither tool, it stops and installs
   nothing. With `--verify-provenance` it also runs `gh attestation verify`.
4. With microVM support: installs libkrun (see [Requirements](#requirements))
   and, on macOS, signs `qontain` with the hypervisor entitlement shipped in
   the archive.
5. Copies `qontain` and `qontain-guest` into `~/.local/bin` (or
   `QONTAIN_INSTALL_DIR`) and renames them into place, so an existing install
   is replaced in one step. Running it again with the same version leaves the
   same files.
6. Prints the installed version and, if the directory is not on your `PATH`,
   the line to add. It never edits shell startup files.

It does not use sudo, except for `--microvm` on Linux, which says so before it
uses it. It refuses to run as root unless you set `QONTAIN_INSTALL_DIR`.

To read the script before running it:

```sh
curl -fsSL https://raw.githubusercontent.com/albyte-ai/qontain/main/install.sh -o install.sh
less install.sh
sh install.sh
```

Each release also carries the `install.sh` it was built with, covered by
`SHA256SUMS` and the build attestation.

## Requirements

### Linux

- x86_64 or aarch64, with glibc 2.17 or newer (the default build) or glibc
  2.34 or newer (the microVM build). musl distributions such as Alpine need
  a [source build](#building-from-source).
- `qontain run` and `qontain compose up` run as root, for namespaces, cgroups
  and iptables (`sudo qontain run ...`). The agents themselves run as an
  unprivileged uid of their own.
- cgroup v2 (the unified hierarchy), the default on current distributions.
- iptables.
- For microVMs: `/dev/kvm` (bare metal, or nested virtualization), and
  libkrun 1.19.7 with libkrunfw 5.6.2. `--microvm` builds libkrun from its
  pinned source release and installs it with the pinned prebuilt libkrunfw
  under `/usr/local`, after checking both against pinned digests. The build
  needs a Rust toolchain ([rustup](https://rustup.rs)); the installer does
  not install one. It uses dnf (Fedora) or apt-get (Debian, Ubuntu) for the
  other build packages; on RHEL-compatible distributions enable the CRB and
  EPEL repositories first, for `glibc-static` and `patchelf`. If libkrun is
  already installed, it is used as is.

### macOS

- Apple Silicon and macOS 14 or newer. Intel Macs have no release; the docker
  backend can be [built from source](#building-from-source).
- [Homebrew](https://brew.sh) in its default prefix, `/opt/homebrew`: the
  installer runs `brew install homebrew/core/libkrun`, and the binary links
  against that libkrun. It expects libkrun 1.19.8 and libkrunfw 5.6.4 and
  stops on another version; `QONTAIN_ALLOW_LIBKRUN_VERSION=<version>` accepts
  a different libkrun.
- `codesign` (Xcode Command Line Tools: `xcode-select --install`).
- No root is needed. See [docs/macos.md](docs/macos.md).

## Release archives

| Archive | Contents |
|---|---|
| `qontain-<version>-x86_64-unknown-linux-gnu.tar.gz` | Namespace sandbox, glibc 2.17+ |
| `qontain-<version>-aarch64-unknown-linux-gnu.tar.gz` | Namespace sandbox, glibc 2.17+ |
| `qontain-microvm-<version>-x86_64-unknown-linux-gnu.tar.gz` | Namespace sandbox and microVMs, glibc 2.34+, needs libkrun |
| `qontain-microvm-<version>-aarch64-unknown-linux-gnu.tar.gz` | Namespace sandbox and microVMs, glibc 2.34+, needs libkrun |
| `qontain-<version>-aarch64-apple-darwin.tar.gz` | microVMs, needs Homebrew's libkrun; includes `qontain.entitlements` |
| `install.sh` | The installer as of this release |
| `SHA256SUMS` | SHA-256 of every file above |

Each archive holds one directory, named like the archive, with `qontain`,
`qontain-guest` (the static Linux helper microVMs run, for the matching
architecture), `LICENSE-MIT`, `LICENSE-APACHE`, `NOTICE` and `README.md`. The microVM build links
libkrun dynamically, which is why it is a separate archive: the default
build runs without it. None of the release builds include the docker
backend; build it from source with `--features docker`.

## Options

| Option | Effect |
|---|---|
| `--version vX.Y.Z` | Install this release instead of the latest |
| `--microvm` | Install microVM support: libkrun, and on Linux the microVM build. The default on macOS |
| `--no-microvm` | Linux: only the namespace sandbox (the default). Refused on macOS, whose release needs libkrun |
| `--verify-provenance` | Also verify the archive's build attestation with `gh`, which must be logged in (`gh auth login`, or `GH_TOKEN` set) |
| `--dry-run` | Print what would be done; download and change nothing |
| `--uninstall` | Remove `qontain` and `qontain-guest` from the install directory |
| `--from-source` | Build from the clone the script is in (`scripts/build-from-source.sh`) |
| `-h`, `--help` | Show the options |

Pass options through a pipe with `sh -s --`, for example
`curl -fsSL .../install.sh | sh -s -- --version v0.1.0`.

| Variable | Effect |
|---|---|
| `QONTAIN_INSTALL_DIR` | Install directory (default `~/.local/bin`). Required to run as root, for example `sudo QONTAIN_INSTALL_DIR=/usr/local/bin sh install.sh` |
| `QONTAIN_VERSION` | Same as `--version` |
| `QONTAIN_DOWNLOAD_BASE` | Base URL of the releases (default `https://github.com/albyte-ai/qontain/releases`). The installer fetches `<base>/latest/download/<file>` or `<base>/download/<version>/<file>`; `file://` works with curl. `SHA256SUMS` then comes from the same place, so it only guards against corruption; use `--verify-provenance` to check where the archive was built |
| `QONTAIN_ALLOW_LIBKRUN_VERSION` | macOS: accept this Homebrew libkrun version |

## Verifying downloads by hand

```sh
v=v0.1.0
base=https://github.com/albyte-ai/qontain/releases/download/$v
curl -fsSLO "$base/SHA256SUMS"
curl -fsSLO "$base/qontain-${v#v}-x86_64-unknown-linux-gnu.tar.gz"
sha256sum -c SHA256SUMS --ignore-missing      # macOS: shasum -a 256 -c SHA256SUMS --ignore-missing
gh attestation verify "qontain-${v#v}-x86_64-unknown-linux-gnu.tar.gz" --repo albyte-ai/qontain
```

`gh attestation verify` checks that the file was built by this repository's
release workflow from a tagged commit. To install by hand, unpack the archive
and copy `qontain` and `qontain-guest` into the same directory on your
`PATH`; `qontain` looks for `qontain-guest` next to itself. On macOS, sign it
after copying:

```sh
codesign --force --sign - --entitlements qontain.entitlements qontain
```

## Upgrading

Run the installer again. It installs the latest release over the existing
one; pin a version with `--version`. Downgrades work the same way. Agent
state in `~/.qontain` is kept.

## Uninstalling

```sh
curl -fsSL https://raw.githubusercontent.com/albyte-ai/qontain/main/install.sh | sh -s -- --uninstall
```

This removes `qontain` and `qontain-guest` from the install directory (set
`QONTAIN_INSTALL_DIR` if you used another one) and nothing else. To remove
the rest:

- Agent state, logs and cached images: `~/.qontain`, or `QONTAIN_HOME` if
  you set it (see [docs/operations.md](docs/operations.md)). Stop running
  agents first.
- libkrun on Linux, if `--microvm` installed it:

  ```sh
  sudo rm -f /usr/local/lib64/libkrun.so* /usr/local/lib64/pkgconfig/libkrun.pc \
    /usr/local/include/libkrun.h /usr/local/lib/*-linux-gnu/libkrunfw.so* \
    /etc/ld.so.conf.d/qontain-libkrun.conf
  sudo ldconfig
  ```

- libkrun on macOS: `brew uninstall libkrun libkrunfw`.

## Building from source

From a clone, with a Rust toolchain ([rustup](https://rustup.rs)):

```sh
git clone https://github.com/albyte-ai/qontain && cd qontain
./install.sh --from-source                # with microVMs; installs libkrun
./install.sh --from-source --no-microvm   # Linux: namespace sandbox only; macOS: docker backend
```

This runs `scripts/build-from-source.sh`, which installs libkrun as described
under [Requirements](#requirements), builds `qontain` (with `--features krun`
for microVMs) and the `qontain-guest` helper for the musl target, signs the
binary on macOS, and installs both into `QONTAIN_INSTALL_DIR`, else
`$PREFIX/bin` (default `~/.local/bin`). For other feature sets, use cargo
directly; see [CONTRIBUTING.md](CONTRIBUTING.md):

```sh
cargo install --path . --locked --features docker   # adds the docker backend
```

## Checking the install

```sh
qontain doctor
```

It reports the build's backends, root, `/dev/kvm`, cgroup v2, user
namespaces, Landlock, iptables, the guest helper and, on macOS, the VMM
sandbox profile, each with what to do about a failure.

## Troubleshooting

**`qontain: command not found`.** The install directory is not on your
`PATH`. Add the line the installer printed, such as
`export PATH="$HOME/.local/bin:$PATH"`, to your shell's startup file
(`~/.bashrc`, `~/.zshrc`, `~/.profile`) and open a new shell.

**`/dev/kvm` is missing or not usable.** MicroVMs on Linux need KVM: bare
metal, or a VM with nested virtualization enabled. Check with
`ls -l /dev/kvm` and `qontain doctor`. Without it, `isolation: microvm` agents are refused rather than run
with weaker isolation. `QONTAIN_ALLOW_ISOLATION_DOWNGRADE=1` runs them in the
namespace sandbox instead.

**cgroup v2 is not mounted.** `qontain doctor` reports `cgroup v2 is not
mounted at /sys/fs/cgroup` on hosts still on cgroup v1. Boot with
`systemd.unified_cgroup_hierarchy=1` on the kernel command line (the default
on current distributions) and reboot.

**`brew install libkrun failed` on macOS.** libkrun used to come from the
`slp/krun` tap, and Homebrew refuses the core formula while the tap's is
installed. Run `brew uninstall libkrun libkrunfw` and `brew untap slp/krun`,
then rerun the installer.

**`Homebrew installed libkrun X, but qontain is tested with Y`.** Homebrew
core moved on. Install the tested version (for example with `brew extract`
into a local tap), or accept the installed one with
`QONTAIN_ALLOW_LIBKRUN_VERSION=X`.

**macOS kills `qontain` at start, or microVMs fail with a hypervisor
error.** The binary is not signed with the hypervisor entitlement, for
example after copying it by hand or replacing it in place. Check with
`codesign -d --entitlements - "$(command -v qontain)"`, and sign it with the
command under [Verifying downloads by hand](#verifying-downloads-by-hand),
or rerun the installer.

**`error while loading shared libraries: libkrun.so.1`.** The Linux microVM
build needs libkrun. Rerun the installer with `--microvm`, which builds it,
or install libkrun 1.19.7 yourself and make sure `ldconfig -p` lists it.

**`checksum mismatch`.** The download does not match `SHA256SUMS`. Nothing
was installed. Retry; if it persists behind a proxy or mirror, download the
files by hand and compare as above.
