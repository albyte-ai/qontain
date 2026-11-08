# Security policy

qontain is an isolation and governance boundary, so we treat escapes and
policy bypasses as vulnerabilities, including:

- an agent reaching the network, the host or another agent other than
  through the broker, on the native sandbox or a microVM
- an agent spending past a budget, calling a tool it is not allowed, or
  sending on a wire that was not declared
- one agent's requests attributed to another
- reading or writing host files outside the agent's volumes
- the broker, dashboard or published ports reachable from anywhere but
  loopback and the agent-facing addresses

Known limits are documented in the
[security model](README.md#security-model) and are not vulnerabilities in
themselves: docker-backend agents can reach host services unless qontain
runs as root on Linux (and on macOS can open direct connections), and on
macOS the VMM process is confined by a sandbox profile rather than
namespaces, and not at all with `QONTAIN_MACOS_SANDBOX=0`.

## Reporting

Please report privately through GitHub's
[private vulnerability reporting](https://github.com/albyte-ai/qontain/security/advisories/new),
not in a public issue. Include the qontain commit, the host OS and
architecture, the isolation mode, and the smallest spec or script that
shows the problem.

You can expect an acknowledgement within a week. Fixes go to the main
branch; there are no maintained release branches yet.
