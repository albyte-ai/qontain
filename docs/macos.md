# microVMs on macOS

macOS has no namespace sandbox, so a macOS microVM gets no network device
at all, only vsock. The agent cannot reach the network or the host except
through the broker, which it reaches on `QONTAIN_BROKER`
(`http://127.0.0.1:9118` in the guest, relayed over vsock to a per-agent
Unix socket). Allowlisted `outbound:` hosts are reached through the broker
too; direct egress is always blocked. Published ports still listen on
`127.0.0.1` only. Design: [design/macos-microvm.md](design/macos-microvm.md).

Volumes are shared with the guest over virtio-fs, which shares directories
only: a volume whose host path is a file is refused at start. Put the file
in a directory of its own and mount that.

The VMM process applies a sandbox profile to itself once libkrun is
configured: no IP networking (it reaches the host only over Unix sockets),
no executing other programs, and writes only to the agent's rootfs, run
directory and volumes. `QONTAIN_MACOS_SANDBOX=0` turns it off, e.g. to
rule it out while debugging. To check both on your Mac:

```
scripts/macos-e2e.sh --skip-setup
QONTAIN_MACOS_SANDBOX=0 scripts/macos-e2e.sh --skip-setup
```

`scripts/macos-e2e.sh` installs libkrun and libkrunfw from Homebrew core,
builds qontain and the `qontain-guest` helper, signs qontain with the
hypervisor entitlement, and runs the checks:

```
brew install libkrun
rustup target add aarch64-unknown-linux-musl
cargo build --release --features krun
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
  cargo build --release -p qontain-guest --target aarch64-unknown-linux-musl
cp target/aarch64-unknown-linux-musl/release/qontain-guest target/release/
codesign --force --sign - --entitlements packaging/macos/qontain.entitlements target/release/qontain
```

`qontain-guest` must sit next to `qontain` (or be named by `QONTAIN_GUEST`).
On Linux, `QONTAIN_MICROVM_NETWORK=vsock` runs microVMs the same way. It is
for testing the macOS model on a Linux host, not a hardened Linux mode.

`./install.sh --from-source` does the same from a clone. The release
installer ([INSTALL.md](../INSTALL.md)) installs libkrun the same way and
signs the prebuilt binary with the entitlements shipped in its archive.
Both expect libkrun 1.19.8 and libkrunfw 5.6.4, the versions qontain is
tested with on macOS. libkrun used to come
from the `slp/krun` tap; if it is still installed from there, Homebrew
refuses the core formula: run `brew uninstall libkrun libkrunfw` (and
`brew untap slp/krun`) first. To remove everything afterwards:

```
brew uninstall libkrun libkrunfw
```
