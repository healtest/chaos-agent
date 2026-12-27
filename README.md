# HealTest Chaos Agent

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)

`HealTest/chaos-agent` is the open-source (Apache 2.0) Linux edge chaos engineering daemon and shared Go wire-protocol module (`pkg/protocol`) for **HealTest**. It connects outbound to a HealTest control plane over WebSocket, executes bounded network and BGP fault injections, and streams multi-protocol synthetic probe and peer-to-peer mesh telemetry.

## Architecture Overview

- **Outbound-Only Control Channel:** The agent initiates a persistent outbound WebSocket connection (`wss://` recommended in production) using Bearer / `X-API-Key` authentication—no inbound ports are opened on the monitored host.
- **Multi-Protocol Synthetic Probes (`network/probes.go`):** Concurrent `icmp`, `tcp`, `http`/`https` (with DNS/TCP/TLS timing breakdown), and `dns` probes plus hop-by-hop path tracing (`TracePath`).
- **Mesh Peer Probing (`mesh/prober.go`):** Pairwise latency, packet loss, and jitter probing across connected agents on `mesh_update` broadcasts.
- **FRRouting BGP Control (`network/bgp.go`):** BGP neighbor shutdown, restoration, flapping, and FIB convergence benchmarking via CLI-only `vtysh` subprocess calls.
- **TLS & Edge Privacy:** Supports custom CA bundles via `CA_CERT_PATH` and edge-level IP anonymization via `ANONYMIZE_LOCAL_IP=true`.

## Privileges & Safety Guardrails

### Why `NET_ADMIN` / `NET_RAW` (or `--privileged`) Is Required

- **`CAP_NET_ADMIN`:** Required by Linux `tc` (`netem`, `tbf`, `prio` qdiscs) and `iptables` to inject and clean up latency, jitter, packet loss, corruption, bandwidth throttling, duplication, traffic drops, and DNS interception rules.
- **`CAP_NET_RAW`:** Required for raw ICMP probes (`ping`) and traceroute probes.
- **`--privileged` (optional):** Only needed if your container runtime blocks `tc`/`iptables` or when orchestrating containerized BGP routers via Docker. Prefer minimal capabilities (`--cap-add=NET_ADMIN --cap-add=NET_RAW`) whenever possible.

### Safety Fuse & C2 Control-Plane Preservation

- **15-Second Safety Fuse Model:** Fault experiments are designed to run with a bounded 15-second default safety fuse and automatic rollback so transient control-plane failures or operator errors never leave hosts degraded indefinitely.
- **C2 Management-Plane Self-Preservation (`ensureC2ControlPlanePreserved`):** Before installing `iptables` traffic-drop rules (`drop_all_traffic`), the agent inserts an `iptables -I OUTPUT 1 -d <c2Host> -p tcp --dport <c2Port> -j ACCEPT` rule protecting the active control-plane WebSocket connection so remote rollback commands can always reach the node.

## Shared Wire Protocol (`pkg/protocol`)

Import the canonical WebSocket/JSON wire contract in Go services:

```go
import "github.com/HealTest/chaos-agent/pkg/protocol"
```

- **Protocol Version:** `protocol.CurrentProtocolVersion` (`"1.0"`). The agent sends `"protocol_version": "1.0"` in its initial `AgentHello` (`type: "registration"`) frame.
- **Version Negotiation:** `protocol.ValidateProtocolVersion(version)` accepts `""` (legacy v0 compatibility) and any major-version `"1.x"` string, rejecting malformed strings or incompatible major versions (e.g., `"0.9"`, `"2.0"`).
- **Canonical Wire Types:** `AgentHello` (alias `RegistrationMessage`), `FaultCommand` (alias `ChaosCommand`), `TelemetryFrame`, `ProbeResult`, `PathHop`, `RollbackAck`, `MeshPeer`, `MeshUpdateMessage`, `MeshProbeResult`, and `MeshTelemetryMessage`.

## Quickstart

### Prerequisites

- Go `1.26.5+` (and `gcc` for `CGO_ENABLED=1 go test -race`)
- Linux with `iproute2` (`tc`), `iptables`, and `iputils-ping` for live fault execution

### Configure

Copy `.env.example` to `.env` and adjust `config.yaml` as needed:

```bash
cp .env.example .env
```

Key environment variables:
- `C2_URL` — WebSocket endpoint (use `wss://<host>:8080/ws/agent` across untrusted networks)
- `C2_API_KEY` — Control-plane authentication key
- `AGENT_NAME` / `TARGET_IP` — Fallback identity and primary probe target
- `CA_CERT_PATH` — Optional PEM path for custom TLS root CAs
- `ANONYMIZE_LOCAL_IP` — Set `true` to omit local IP from registration frames

### Build & Test

```bash
go vet ./...
go build ./...
CGO_ENABLED=1 go test -race ./...
bash tests/protocol_test.sh
```

`tests/protocol_test.sh` runs safely as a non-root user (dry-run syntax checks plus `pkg/protocol` race tests) and executes live `tc`/`iptables` checks with clean teardown when run as `root`.

### Container Build

```bash
docker build -t healtest/chaos-agent:local .
```

## Governance & Legal

- [LICENSE](./LICENSE) — Apache License 2.0
- [SECURITY.md](./SECURITY.md) — Vulnerability disclosure policy and threat model
- [CONTRIBUTING.md](./CONTRIBUTING.md) — Development workflow, testing standards, and DCO
- [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md) — Dependency licenses and FRRouting GPL-2.0 CLI-only boundary
