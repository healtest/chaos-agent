# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `HealTest/chaos-agent` or its shared `pkg/protocol` package, please report it privately rather than opening a public issue.

- **GitHub Security Advisories (Preferred):** Submit a private vulnerability report via [GitHub Security Advisories](https://github.com/HealTest/chaos-agent/security/advisories/new).
- **Security Contact:** Follow the published disclosure contact at `https://healtest.dev/.well-known/security.txt`.
- **What to Include:**
  - Affected package or file (e.g., `main.go`, `pkg/protocol`, `network/`, `mesh/`) and commit SHA or release tag.
  - Minimal reproduction steps or proof of concept.
  - Expected security impact and any suggested remediation.

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.

## Supported Versions

Security fixes are maintained for the active `main` branch and the latest published release.

## Threat Model Summary

`chaos-agent` runs with elevated network privileges on target infrastructure to inject controlled faults (`tc`, `iptables`, FRRouting `vtysh`) and stream synthetic telemetry. Its security posture centers on minimizing blast radius and preventing remote host lockouts:

- **Outbound-Only Control Channel:** The agent opens no inbound listening sockets. All command and telemetry traffic travels over a single outbound WebSocket connection authenticated with Bearer / `X-API-Key` credentials.
- **Transport Security & Custom CAs:** Production deployments should always use `wss://` (TLS 1.2+). Custom enterprise/internal certificate authorities are supported via `CA_CERT_PATH`.
- **Management-Plane Self-Preservation:** Before injecting traffic-drop rules, the agent inserts an `iptables` `OUTPUT` `ACCEPT` rule for the active control-plane host and TCP port so fault injection cannot sever rollback connectivity.
- **Input Sanitization:** Targets, hostnames, and probe arguments are validated to reject shell metacharacters before invoking OS utilities (`iptables`, `tc`, `ping`, `traceroute`, `vtysh`).
- **Edge Privacy Controls:** `ANONYMIZE_LOCAL_IP=true` strips the agent's local IP address from outbound registration frames.
- **Least-Privilege Runtime:** Prefer granting only the Linux capabilities required for your workload (`NET_ADMIN`, `NET_RAW`) rather than `--privileged` when full container privilege is unnecessary.

## Scope & Safe Harbor

**In Scope**

- Command injection, argument sanitization, or privilege-boundary bypasses in `chaos-agent`.
- Authentication, TLS verification (`CA_CERT_PATH`), or control-plane self-preservation bypasses.
- Wire-protocol parsing issues or unsafe deserialization in `pkg/protocol`.

**Out of Scope**

- Denial-of-service testing or automated scanning against live deployments without explicit written authorization.
- Social engineering or physical attacks against infrastructure operators.
