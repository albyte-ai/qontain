# Contributing

Thanks for helping. Issues and pull requests are welcome; for anything
large, open an issue first so we can agree on the approach.

## Build and test

```bash
cargo build                       # native sandbox (Linux), the default
cargo build --features krun       # plus microVMs; needs libkrun (see ./install.sh)
cargo build --no-default-features --features docker   # docker backend only

cargo test
cargo fmt --all --check
cargo clippy -- -D warnings
cargo clippy --features krun -- -D warnings
scripts/check-coverage.sh         # needs cargo-llvm-cov
```

CI runs these on every push. Line coverage stays above 90%.

The SDKs have their own tests:

```bash
cd sdk/python && PYTHONPATH=src python -m unittest discover -s tests
cd sdk/typescript && npm install && npm run typecheck && npm test
```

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
`QONTAIN_MICROVM_NETWORK=vsock`. [`infra/testbed`](infra/testbed) deploys a
suitable KVM host on EC2.

## Style

- Match the code around you, and keep diffs focused on one change.
- Comment only what the code cannot say. Explain why in the commit message.
- Commit messages: a short imperative subject, then what changed and why.
