# Engineering standards

These rules apply to every change. Reviews check them; CI enforces the ones
a tool can check.

## Code

- **Names.** Rust API guidelines: `snake_case` functions and modules,
  `UpperCamelCase` types, `SCREAMING_SNAKE_CASE` constants. A name says what
  a thing is or does in the domain (`reservation`, `allowlist`), not how it
  is built (`data`, `info`, `helper`, `manager`, `util`). Booleans read as
  predicates (`is_tripped`, `has_ceiling`).
- **Constants.** No unexplained literal in logic. A number or string that
  means something (a limit, a timeout, a header, a path, a port) is a named
  `const` at the top of the module that owns it, typed with its unit
  (`Duration`, not a bare `u64` of seconds). A value shared across modules
  lives in exactly one place and is imported.
- **Functions.** One job each. Prefer early returns to nesting. A function
  that needs a comment to explain its sections is several functions.
- **Errors.** Library code returns `Result` with context naming what was
  being done and with which input (`cannot open {path}: {e}`), never the
  secret it handled. No `unwrap`/`expect` outside tests except on invariants
  the code itself guarantees, and those say which invariant.
- **Unsafe.** Every `unsafe` block has a `// SAFETY:` comment stating why
  its preconditions hold.

## Comments

The code is the documentation. A comment is written only when all of these
hold:

1. it states a fact the code cannot show (an external constraint, why the
   obvious alternative is wrong, an ordering or concurrency requirement, a
   workaround for a named upstream bug);
2. a reader would act differently without it;
3. it has no better home (a name, a type, a test, the commit message).

Not written: narration of what the next lines do, restated names, section
banners, history ("previously…", "now…"), commented-out code, TODO without
an owner and an issue. Public items carry a short `///` doc comment that
says what they are for and what they guarantee, not how they work. Plain,
precise English; no filler or promotional wording.

## Tests

- **Layout.** One test file per source file, mirroring its path:
  - unit tests for `src/a/b.rs` live in `src/a/b/tests.rs`, declared from
    `b.rs` as `#[cfg(test)] mod tests;` (for `mod.rs`, in the module's
    directory as `tests.rs`);
  - integration tests that exercise `src/a/b.rs` through the public API live
    in `tests/a_b.rs`;
  - end-to-end checks that need a real host (root, KVM, Docker, a Mac) live
    in `scripts/*-e2e.sh`.
- **What a test proves.** Each test states a behaviour of the business logic
  in its name (`a_request_over_the_ceiling_trips_the_breaker`) and asserts
  the outcome a user or caller depends on: values, errors, side effects,
  what did *not* happen. A test that only executes code without a meaningful
  assertion is not a test.
- **No duplication.** One test per behaviour. Cases that differ only in
  input and expected output are one parameterized test (`rstest` with
  `#[case]`), not copies. A test may cover several branches when they are
  one behaviour.
- **Fixtures.** Shared setup is a fixture or helper in the test file (or in
  `tests/common/` for integration tests), named for what it builds.
- **Determinism.** No sleeps to wait for state; wait on the condition with a
  deadline. Bind only `127.0.0.1` and port 0. Temporary files in `tempfile`
  directories.
- **Coverage.** Every dimension `cargo llvm-cov --branch` reports (lines,
  regions, functions, branches) is kept at 100% for the code a test run can
  reach. Code that needs root, KVM or Docker is reached by the privileged
  and e2e suites and measured there; it is never excluded to make a number.
- **Mutation testing.** `cargo mutants` on the business logic (admission,
  budgets, allowlists, credentials, metering, wire authentication, the
  firewall guard) leaves no surviving mutant: every way of breaking the
  logic is caught by a test. Each pull request runs it on the lines it
  changes (`.github/workflows/mutants.yml`); a survivor in code only root,
  KVM or Docker reaches is listed in the pull request with the suite that
  covers it.
