# Contributing

Thanks for helping. Issues and pull requests are welcome; for anything
large, open an issue first so we can agree on the approach.


Read [docs/engineering-standards.md](docs/engineering-standards.md) before
your first change: naming, constants, comments, test layout and coverage.

## Build and test

```bash
cargo build                       # native sandbox (Linux), the default
cargo build --features krun       # plus microVMs; needs libkrun (scripts/build-from-source.sh installs it)
cargo build --no-default-features --features docker   # docker backend only

cargo test
cargo fmt --all --check
cargo clippy -- -D warnings
cargo clippy --features krun -- -D warnings
scripts/check-coverage.sh         # needs cargo-llvm-cov
```

CI runs these on every push. Line coverage stays at or above 91% for the
workspace in CI (`cargo llvm-cov --workspace --fail-under-lines 91`) and
80% for each core module in `scripts/check-coverage.sh`. Use
cargo-llvm-cov 0.9 or later: older releases miss the unit-test binaries
under cargo's new build-dir layout and report too little.

The SDKs have their own tests:

```bash
cd sdk/python && PYTHONPATH=src python -m unittest discover -s tests
cd sdk/typescript && npm install && npm run typecheck && npm test
```

`scripts/build-from-source.sh` (or `./install.sh --from-source`) installs
libkrun, builds qontain with microVM support and the `qontain-guest`
helper, and installs both. `install.sh` itself is the release installer;
`scripts/test-install.sh [shell]` tests it against a fake release served on
127.0.0.1 (CI runs it under sh, bash and dash). Keep `install.sh` POSIX sh
and shellcheck-clean, and its libkrun pins equal to
`scripts/build-from-source.sh`'s (the test checks).

The minimum supported Rust version is `rust-version` in Cargo.toml (1.89);
the MSRV CI job builds with it.

## Property, snapshot, fuzz and load tests

- Property tests (proptest) run with `cargo test`; `PROPTEST_CASES=4096`
  runs many more cases, as the nightly workflow does.
- Snapshots (`tests/snapshots`, insta) cover CLI help, `qontain events`
  output and spec errors. After an intended change, review and accept the
  new output with `cargo insta review` (or `INSTA_UPDATE=always cargo test`
  and read the diff) and commit it.
- `tests/fixtures/providers` holds recorded provider responses that must be
  metered exactly; `tests/fixtures/state` holds state files older versions
  wrote. Add a fixture when a provider shape or a state format changes.
- Fuzz targets live in `fuzz/` (cargo-fuzz, nightly):
  `cd fuzz && cargo +nightly fuzz run metering corpus/metering seeds/metering -- -max_total_time=60`.
- `scripts/load/broker-load.sh` measures the broker's added latency, RSS and
  fds, and `scripts/soak-native.sh` checks native sandboxes leak nothing
  over many starts and stops; see [scripts/load](scripts/load/README.md).
- `cargo deny check` checks advisories, licenses and sources (`deny.toml`).

## End-to-end tests

Isolation is only proven by running it. Changes to the sandbox, the
microVM path or the broker need the end-to-end suites on a real host:

| Script | Host |
|---|---|
| `sudo scripts/microvm-e2e.sh target/release/qontain` | Linux with `/dev/kvm`, built with `--features krun` |
| `sudo scripts/broker-e2e.sh target/release/qontain` | Same, plus outbound HTTPS |
| `sudo scripts/docker-e2e.sh target/release/qontain` | Linux with Docker, built with `--features docker` |
| `scripts/macos-e2e.sh` | Apple Silicon Mac |

The Linux suites also run against vsock-only VMs with
`QONTAIN_MICROVM_NETWORK=vsock`; they need a host with KVM, such as a
bare-metal or nested-virtualization cloud instance.

The suites pull `alpine:3.22` and the docker tests `busybox:latest` from
Docker Hub. Set `QONTAIN_TEST_ALPINE_IMAGE` and `QONTAIN_TEST_BUSYBOX_IMAGE`
to pull them from elsewhere (CI uses `public.ecr.aws/docker/library/...`);
pass them through `sudo` with `--preserve-env`.

## Style

- Match the code around you, and keep diffs focused on one change.
- Comment only what the code cannot say. Explain why in the commit message.
- Commit messages: a short imperative subject, then what changed and why.

## Licensing

qontain is licensed under MIT OR Apache-2.0. Unless you explicitly state
otherwise, any contribution intentionally submitted for inclusion by you,
as defined in the Apache-2.0 license, shall be dual licensed under both,
without any additional terms or conditions.
