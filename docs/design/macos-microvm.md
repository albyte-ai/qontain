# macOS microVM backend

Status: implemented and verified. `scripts/macos-e2e.sh` passes on an
Apple Silicon Mac with libkrun 1.19.8 and libkrunfw 5.6.2 from the
`libkrun/krun` Homebrew tap (formerly `slp/krun`). The same checks, plus `scripts/microvm-e2e.sh`
and `scripts/broker-e2e.sh`, pass against vsock-only VMs on Linux KVM
(`QONTAIN_MICROVM_NETWORK=vsock`).

Differences from the proposal below, found while building it:

- The guest serves the broker on `127.0.0.1:9118`, not
  `169.254.169.253`, and `QONTAIN_BROKER` points there.
- `qontain-guest` takes the agent command after `--exec`, not `--`:
  libkrun passes exec arguments on the kernel command line after its own
  `--`, and the kernel drops everything after a second one.
- Volumes are extra virtio-fs devices that `qontain-guest` mounts, rather
  than libkrun mapped volumes.
- The helper is copied into the agent's root filesystem at
  `/.qontain/qontain-guest`.
- libkrun loads `libkrunfw.5.dylib` by file name, so the VMM is started
  with Homebrew's lib directory on `DYLD_FALLBACK_LIBRARY_PATH`.
- The VMM runs under a sandbox profile by default (no IP networking, no
  new programs, writes only to the agent's files); `QONTAIN_MACOS_SANDBOX=0`
  turns it off.

## Problem

On macOS, qontain can only run agents with the docker backend. Docker
containers there share the Docker Desktop VM's kernel with every other
container, and the broker is the only egress control. People developing
agents on Macs therefore cannot run them with the isolation that
production Linux hosts give them, and nothing they test locally
exercises the microVM path.

The Linux microVM backend cannot be reused as is. Its network policy
comes from the native sandbox: a network namespace, a veth pair and
iptables rules (`crates/qontain-native/src/network.rs`). macOS has none
of those, and libkrun's default TSI networking makes every guest
connection from the VMM process on the host, which on macOS would mean
unrestricted egress.

## Goals

- `isolation: microvm` on Apple Silicon Macs, with the same guarantees
  as Linux: the agent runs in its own kernel, cannot reach the network
  except through the broker, and cannot reach host services.
- Published ports on `127.0.0.1` only, as on Linux.
- Broker attribution, budgets, tool calls, channels and the flight
  recorder unchanged.

## Non-goals

- Intel Macs: libkrun supports macOS only on ARM64 (HVF), per its README.
- Direct, allowlisted egress (`outbound:` hosts reached without the
  broker). On macOS all egress goes through the broker.
- The native (namespace) sandbox on macOS.

## What libkrun provides (verified against v1.19.7 `include/libkrun.h`)

- `krun_disable_implicit_vsock()` followed by `krun_add_vsock(ctx, 0)`
  gives the guest a vsock device with TSI hijacking off. Per the header,
  if no network device is added either, the guest has no IP path out.
- `krun_add_vsock_port2(ctx, port, unix_path, listen)`: with
  `listen = false` the guest connects to vsock `port` and reaches a Unix
  socket on the host. With `listen = true` the host side initiates
  connections into the guest.
- `krun_set_port_map`: passing an empty array exposes no guest ports.
  Passing NULL exposes every listening guest port. qontain already passes
  an empty array when no ports are declared (`crates/qontain-krun/src/vm.rs`).
- `krun_get_shutdown_eventfd` (orderly guest shutdown) is available only
  on macOS/aarch64, so `qontain stop` can be graceful there, unlike on
  Linux.
- Building on macOS needs macOS 14+, Rust, and Homebrew `lld` and `xz`
  (libkrun README).
- The VMM binary must be code-signed with the
  `com.apple.security.hypervisor` entitlement. Upstream's example file
  (`examples/chroot_vm.entitlements`) also lists
  `com.apple.security.cs.disable-library-validation`, misspelled with a
  trailing `r`. That key does nothing as written, so qontain's file
  should spell it correctly.

## Proposal

### Network: vsock only, nothing else

The VMM gets vsock without TSI and no network device. The guest has no
route anywhere, so there is no policy to enforce and nothing to bypass.
This matches the Linux default of deny-all, by construction rather than
by firewall rules.

### Broker access: one Unix socket per agent

- The broker gains a Unix-socket listener per agent at
  `~/.qontain/run/<agent>/broker.sock`, attributed to that agent by which
  socket the request arrived on. Linux attributes by source IP.
- The VMM maps a guest vsock port to that socket (`listen = false`).
- Inside the guest, a small static helper (`qontain-guest`, an
  aarch64-linux-musl binary mounted read-only) adds `169.254.169.253` to
  the guest loopback and relays TCP connections on it to the vsock port.
  `QONTAIN_BROKER`, `ANTHROPIC_BASE_URL` and the SDKs then work
  unchanged.
- The helper runs first, then execs the agent's entrypoint. The
  entrypoint and its arguments are passed through unchanged.

### Published ports

- For `-p host:guest`, the VMM maps a vsock port with `listen = true` to
  a host Unix socket, and `qontain-guest` relays that vsock port to
  `127.0.0.1:guest` inside the guest.
- On the host, the existing `PortForwarder` listens on
  `127.0.0.1:host_port` and relays to the Unix socket. That needs a small
  change: it currently relays only to TCP targets.

### Host isolation

There is no network path from the guest, so host services are
unreachable. The VMM process itself runs unsandboxed on macOS, since the
seccomp filter, namespaces and cgroups are Linux-only. A guest escape
would therefore land as the invoking user. That is the main gap against
Linux; see "Risks".

### Resources

Memory and vCPUs come from the VM configuration, as on Linux. There are
no cgroups, so the VMM's own overhead is not capped.

### Lifecycle

- `qontain stop` writes to the shutdown eventfd for an orderly guest
  shutdown, then escalates to SIGKILL after the timeout, as now.
- `run -d` uses the existing background process.

### Packaging

- A `krun` build on macOS links libkrun and libkrunfw, both built from
  source with the steps above.
- `qontain` is ad-hoc signed with an entitlements file
  (`codesign --entitlements qontain.entitlements -s - qontain`). That is
  an extra install step, so the README needs it.
- `qontain-guest` is cross-compiled for `aarch64-unknown-linux-musl` and
  shipped next to `qontain`.

## Alternatives considered

- **TSI with a host-side allowlist:** libkrun makes the guest's
  connections from the VMM process, so enforcement would mean
  intercepting them on the host. On macOS that needs a network extension
  or `pf` rules matched to the VMM's process. Rejected: more moving
  parts, and weaker than having no path at all.
- **virtio-net through gvproxy:** gives the guest a real network that
  qontain would then have to filter. Rejected for the same reason.
- **Docker backend only:** today's state. Keeps a shared kernel and no
  egress control beyond the broker.

## Risks and open questions

- **Unsandboxed VMM:** on Linux the VMM is in a namespace, a cgroup and
  under seccomp. On macOS a hypervisor escape would run as the user.
  Option: wrap the VMM in an App Sandbox profile. Unverified that libkrun
  works under one.
- **Unverified on real hardware:** that `krun_add_vsock_port2` with
  `listen = true` behaves the same on macOS as on Linux, and that
  libkrunfw builds and loads as `libkrunfw.5.dylib` (the name libkrun's
  source expects on macOS) with the documented toolchain.
- **Testing:** GitHub's macOS runners are themselves VMs, and whether
  they allow nested virtualization is unverified. Plan on an Apple
  Silicon Mac instead: a developer machine, or an EC2 `mac2.metal`
  (listed in us-east-1 as `arm64_mac`; Dedicated Hosts with a 24-hour
  minimum allocation).
- **Broker change:** per-socket attribution adds a second attribution
  path, which needs tests that it cannot be confused with the IP path.

## Test plan

On an Apple Silicon Mac, port `scripts/microvm-e2e.sh` and
`scripts/broker-e2e.sh`, minus the iptables-specific checks, and add:

- the guest has no route to `1.1.1.1` or to the host's addresses
- the broker is reachable only through the agent's own socket
- published ports answer only on `127.0.0.1`
- `stop` shuts the guest down cleanly through the shutdown eventfd

## Effort

Roughly 3-5 days:

- `qontain-guest` relay
- broker Unix-socket attribution
- macOS VMM configuration, signing and packaging
- PortForwarder Unix targets
- porting the e2e scripts

This assumes access to an Apple Silicon Mac for testing.
