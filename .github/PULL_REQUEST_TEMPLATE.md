## What and why

<!-- What changes, and why. Link the issue if there is one. -->

## How it was tested

<!-- Commands run and their results. Changes to the sandbox, the microVM
path or the broker need the end-to-end suites on a real host (see
CONTRIBUTING.md); say which ran, or why they could not. -->

- [ ] `cargo fmt --all --check`
- [ ] `cargo clippy --all-targets -- -D warnings` (and `--features krun`, `--features docker`)
- [ ] `cargo test`
- [ ] Snapshots changed on purpose and reviewed (`cargo insta review`)
- [ ] End-to-end suites, where relevant:

## Security impact

<!-- Does this change what an agent can reach, spend or read? If it fixes a
vulnerability, report it privately first (SECURITY.md). -->
