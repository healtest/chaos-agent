# HealTest Chaos Agent

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)

`HealTest/chaos-agent` is the open-source (Apache 2.0) Linux edge chaos engineering daemon and shared Go wire-protocol module (`pkg/protocol`) for **HealTest**. It connects outbound to a HealTest control plane over encrypted WebSocket (`wss://`), executes bounded network and BGP fault injections protected by an autonomous safety fuse, and streams multi-protocol synthetic probe and peer-to-peer mesh telemetry.

## Architecture Overview

- **Outbound-Only Encrypted Control Channel:** Initiates a persistent outbound `wss://` WebSocket connection using Bearer / `X-API-Key` authentication—no inbound ports are opened on the monitored host. Plaintext `ws://` is **rejected by default** unless explicitly enabled via `ALLOW_INSECURE_WS=true` or `--allow-insecure-ws` for local lab testing.
- **Resilient Reconnects:** Uses capped exponential backoff (`1s` → `2s` → `4s` → `8s` → `16s` → `30s` max) with `±20%` jitter, resetting immediately to `1s` once a WebSocket handshake succeeds.
- **Autonomous Safety Fuse (`safety/fuse.go`):** Enforces an agent-side dead-man's switch (default `15s`), C2-disconnect auto-rollback, startup orphan-rule cleanup, and graceful `SIGTERM`/`SIGINT` rollback so dropped links or crashes cannot strand a host with active faults.
- **Multi-Protocol Synthetic Probes & Steady-State Assertions (`network/probes.go`):** Concurrent `icmp`, `tcp`, `http`/`https` (with DNS/TCP/TLS timing breakdown), and `dns` (capturing up to 16 resolved IP records) probes, hop-by-hop path tracing (`TracePath`), and deterministic steady-state assertion evaluation (`EvaluateAssertion`, `RunAssertionsConcurrently`).
- **Mesh Peer Probing (`mesh/prober.go`):** Pairwise latency, packet loss, and jitter probing across connected agents on `mesh_update` broadcasts.
- **FRRouting BGP Control (`network/bgp.go`):** BGP neighbor shutdown, restoration, flapping, and FIB convergence benchmarking via CLI-only `vtysh` subprocess calls.
- **Pure-Go Host Resource & Process Chaos (`host/stress.go`, `host/disk.go`, `host/process.go`):** Duty-cycled CPU burn (`stress_cpu`), cgroup/procfs-aware capped memory pressure (`stress_memory`), rolling-file disk I/O pressure (`stress_disk_io`), headroom-guarded temporary disk fill (`fill_disk`), and fail-closed allowlisted process termination (`kill_process`)—all implemented in pure Go with zero external stress binaries (`stress-ng`) and wired directly into `SafetyFuseManager`.
- **L7 DNS & Port-Scoped TCP Dependency Faults (`network/l7_faults.go`):** Pure-Go RFC 1035 DNS `NXDOMAIN` UDP responder (`dns_mode: "nxdomain"`, with optional `dns_target_domain` scoping and C2 hostname bypass), tagged DNS `timeout`/`drop` rules, and tagged port-scoped TCP `drop`/`reset` (`REJECT --reject-with tcp-reset`) rules (`inject_tcp_fault` / `clear_tcp_fault`) with deterministic `healtest-l7-dns`/`healtest-l7-tcp` cleanup.
- **Optional Kubernetes Fault Runner (`k8s/`, `AGENT_MODE=kubernetes` / `--k8s`):** Strictly opt-in (zero K8s client initialization in default `AGENT_MODE=host`), supporting local-node pod discovery (`k8s_inventory` every `10s`), Pod Kill (`k8s_pod_kill`), cgroup v2 Container Pause/Unpause (`k8s_container_pause` / `k8s_container_unpause`), and Pod Network Latency/Loss (`k8s_pod_netem` / `k8s_clear_pod_netem`) with an immutable protected namespace denylist (`kube-system`, `kube-public`, `kube-node-lease`, and self pod) and full `SafetyFuseManager` rollback. Packaged via a least-privilege Helm v3 DaemonSet chart at [`deploy/helm/healtest-agent`](./deploy/helm/healtest-agent/README.md).
- **TLS & Edge Privacy:** Runtime container images ship with Debian `ca-certificates` (`/etc/ssl/certs/ca-certificates.crt`) for out-of-the-box `wss://` verification, optional custom CA merging via `CA_CERT_PATH` (TLS 1.2+ minimum), and edge-level IP anonymization via `ANONYMIZE_LOCAL_IP=true`.

## Privileges & Safety Guardrails

### Why `NET_ADMIN` / `NET_RAW` (or `--privileged`) Is Required

- **`CAP_NET_ADMIN`:** Required by Linux `tc` (`netem`, `tbf`, `prio` qdiscs) and `iptables` to inject and clean up latency, jitter, packet loss, corruption, bandwidth throttling, duplication, traffic drops, and DNS interception rules.
- **`CAP_NET_RAW`:** Required for raw ICMP probes (`ping`) and traceroute probes.
- **`--privileged` (optional):** Only needed if your container runtime blocks `tc`/`iptables` or when orchestrating containerized BGP routers via Docker. Prefer minimal capabilities (`--cap-add=NET_ADMIN --cap-add=NET_RAW`) whenever possible.

### Autonomous Safety Fuse, Orphan Cleanup & Graceful Shutdown

- **Default Dead-Man's Switch (`DEFAULT_SAFETY_FUSE_SEC`, default `15`):** Every destructive fault arms or resets an autonomous rollback timer (`cmd.DurationSec`, falling back to `DEFAULT_SAFETY_FUSE_SEC`). Setting `DEFAULT_SAFETY_FUSE_SEC=0` fails closed to `15s` unless `ALLOW_UNBOUNDED_FAULTS=true` is explicitly configured.
- **C2 Disconnect Auto-Rollback (`DISCONNECT_ROLLBACK_SEC`, default `15`):** If the WebSocket connection to C2 drops while any fault is active, the agent rolls back all active faults within `DISCONNECT_ROLLBACK_SEC` (or sooner if the remaining fault fuse is shorter) and queues a `RollbackAck` (`reason: "c2_disconnected"`) to flush on reconnect.
- **Startup Orphan-Rule Cleanup:** Before dialing C2, the agent runs `ensureC2ControlPlanePreserved()` followed by full fault cleanup so leftover `tc`/`iptables`/FRR rules from a prior `SIGKILL` or OOM crash are purged automatically (`reason: "startup_orphan_cleanup"`).
- **Graceful `SIGTERM` / `SIGINT` Shutdown:** On receiving `SIGTERM` or `SIGINT`, the agent cancels probing, immediately rolls back all active faults (`reason: "signal_shutdown"`), sends a normal WebSocket close frame (`CloseNormalClosure`) within a 2-second deadline, and exits `0`.
- **C2 Management-Plane Self-Preservation (`ensureC2ControlPlanePreserved`):** Before any `iptables`-mutating fault (`drop_all_traffic`, `packet_loss`, `inject_dns_failure`, `inject_tcp_fault`), the agent ensures `iptables -I OUTPUT 1 -d <c2Host> -p tcp --dport <c2Port> -j ACCEPT` is present and refuses port-scoped TCP faults targeting the active C2 host:port or SSH port `22`.

### Host Resource Chaos Primitives & Hardcoded Safety Ceilings

- **CPU Burn (`stress_cpu` / `clear_stress_cpu`):** Pure-Go duty-cycled worker goroutines (`cpu_workers` clamped to `1..runtime.NumCPU()`, `cpu_load_pct` clamped to `10..95`, default `80`) over a `100ms` period so C2 heartbeats continue normally and workers terminate cleanly on rollback.
- **Capped Memory Pressure (`stress_memory` / `clear_stress_memory`):** Reads available headroom from Linux cgroup v2 (`/sys/fs/cgroup/memory.max` & `memory.current`), cgroup v1, and `/proc/meminfo` (`MemAvailable`/`MemTotal`), enforces a **hardcoded immutable `<= 85%` RAM safety ceiling** (clamping oversized `memory_mb` / `memory_pct` requests to prevent OOM lockups), touches one byte per `4 KiB` page in `4 MiB` chunks, and immediately reclaims buffers via `runtime.GC()` + `debug.FreeOSMemory()` on rollback or `SIGTERM`.
- **Disk I/O Pressure (`stress_disk_io` / `clear_disk_io`):** Launches `1..4` workers (`disk_io_workers`) running sequential write + `file.Sync()` + read loops (`disk_io_block_kb` clamped to `4..1024`, default `64` KB) against a fixed `16 MiB` rolling scratch file per worker so I/O stress never fills the disk.
- **Safe Temp Disk Fill (`fill_disk` / `clear_disk_fill`):** Writes non-sparse `4 MiB` chunked temp files (`healtest-fill-*.tmp`) strictly inside `/tmp/healtest-chaos-fill` (overridable via `CHAOS_DISK_DIR` only to validated non-system paths; `/`, `/etc`, `/usr`, `/var/lib`, `/boot`, `/home`, and symlinks into them are rejected). Queries `syscall.Statfs` to enforce a **mandatory `>= 10%` of filesystem capacity (or `256 MB` minimum, whichever is larger) free-space floor**, and guarantees 100% auto-delete of `healtest-*.tmp` files on `clear_disk_fill`, `restore_traffic`, safety-fuse expiry, `SIGTERM`/`SIGINT`, and agent **startup orphan cleanup**.
- **Allowlisted Process Termination (`kill_process`):** Fails closed by default (`allowed_kill_processes: []` / `ALLOWED_KILL_PROCESSES` unset rejects every `kill_process` command). Host administrators must explicitly opt in locally to specific process names via `ALLOWED_KILL_PROCESSES` or `config.yaml`. Only `SIGTERM` (default) and `SIGKILL` are accepted, process names are validated to reject paths/wildcards/whitespace, and a **hardcoded immutable denylist** unconditionally blocks PID `<= 1`, own agent PID, parent PID, and critical daemons (`init`, `systemd`, `sshd`, `dockerd`, `containerd`, `containerd-shim`, `kubelet`, `chaos-agent`, `healtest-c2`, `c2-server`, `zebra`, `bgpd`, `isisd`, `watchfrr`) even if listed in local config.
- **L7 DNS (`nxdomain`/`timeout`/`delay`) & Port-Scoped TCP Dependency Faults (`inject_tcp_fault` / `clear_tcp_fault`):**
  - `inject_dns_failure` supports `dns_mode: "nxdomain"` (pure-Go RFC 1035 local UDP responder on `127.0.0.1:<ephemeralPort>` returning `RCODE=3` with optional `dns_target_domain` scoping and C2 hostname bypass via tagged `healtest-l7-dns` NAT rules), `"timeout"`/`"drop"` (tagged port 53 UDP/TCP `DROP`), and `"delay"` (`tc prio` delay).
  - `inject_tcp_fault` (`target_port: 1..65535`, optional `target_ip`, `tcp_mode: "drop" | "reset"`) installs tagged `healtest-l7-tcp` `DROP` or `REJECT --reject-with tcp-reset` rules while refusing SSH port `22` and the active C2 control-plane host:port. All L7 rules and listeners are cleaned up deterministically on `clear_dns_failure`, `clear_tcp_fault`, `restore_traffic`, and `SafetyFuseManager` rollback.

## Shared Wire Protocol (`pkg/protocol`)

Import the canonical WebSocket/JSON wire contract in Go services:

```go
import "github.com/HealTest/chaos-agent/pkg/protocol"
```

- **Protocol Version:** `protocol.CurrentProtocolVersion` (`"1.0"`). The agent sends `"protocol_version": "1.0"` in its initial `AgentHello` (`type: "registration"`) frame.
- **Version Negotiation:** `protocol.ValidateProtocolVersion(version)` accepts `""` (legacy v0 compatibility) and any major-version `"1.x"` string, rejecting malformed strings or incompatible major versions (e.g., `"0.9"`, `"2.0"`).
- **Canonical Wire Types:** `AgentHello` (alias `RegistrationMessage`, with `agent_mode` and optional `k8s_inventory`), `FaultCommand` (alias `ChaosCommand`, including `execution_id`, `assertions`, host/L7 fields, and K8s target fields), `TelemetryFrame`, `ProbeResult` (including `dns_answers`), `PathHop`, `RollbackAck`, `AssertionSpec`, `AssertionResult`, `AssertionFrame` (`type: "assertion_result"`), `K8sPodInfo`, `K8sInventoryFrame` (`type: "k8s_inventory"`), `MeshPeer`, `MeshUpdateMessage`, `MeshProbeResult`, and `MeshTelemetryMessage`.

### Steady-State Assertion Wire Frames (`AssertionFrame`)

During scenario execution, C2 activates edge-side steady-state probes via `FaultCommand` (`action: "set_assertions"`, `execution_id`, `assertions: []AssertionSpec`) and clears them with `action: "clear_assertions"` (also cleared automatically by `clearChaos()` / safety-fuse rollback). While active, the agent evaluates all assertions concurrently on each 2-second probe tick and streams an `AssertionFrame`:

```json
{
  "type": "assertion_result",
  "agent_id": "edge-node-1",
  "execution_id": "exec-1",
  "results": [
    {
      "assertion_id": "api-health",
      "name": "API 200 SLA",
      "passed": true,
      "status": "PASS",
      "observed_latency_ms": 12.4,
      "observed_http_status": 200,
      "evaluated_at": "2026-12-28T14:00:00Z"
    }
  ],
  "timestamp": "2026-12-28T14:00:00Z"
}
```

## Configuration & Environment Precedence

Container images bake sensible defaults into `/app/config.yaml` (`8.8.8.8`, `8.8.4.4`, `9.9.9.9`, `probe_type: icmp`), so no external bind mounts are required. Configuration precedence is:

1. **CLI flags** (`--config <path>`, `--allow-insecure-ws`)
2. **Environment variables** (explicitly override baked or mounted YAML values)
3. **YAML config file** (`CONFIG_PATH`, `./config.yaml`, or `/app/config.yaml`)
4. **Built-in defaults**

| Variable / Flag | Default | Description |
| :--- | :--- | :--- |
| `C2_URL` | `wss://127.0.0.1:8080/ws/agent` | Control-plane WebSocket URL (`wss://` required unless `ALLOW_INSECURE_WS=true`) |
| `C2_API_KEY` / `HEALTEST_API_KEY` | *(required)* | Control-plane Bearer / `X-API-Key` token (agent fails fast if unset) |
| `ALLOW_INSECURE_WS` / `--allow-insecure-ws` | `false` | Opt in to plaintext `ws://` for local/sandbox labs only |
| `CONFIG_PATH` / `--config` | `./config.yaml` or `/app/config.yaml` | Optional YAML config file path |
| `AGENT_NAME` | `active-node-1` | Overrides YAML `agent_name` |
| `TARGET_IP` | `8.8.8.8` | Promotes/sets the primary probe target (overrides YAML primary target) |
| `TARGETS` | *(YAML list)* | Comma-separated target list replacing YAML `targets` |
| `PROBE_TYPE` / `PROBE_PORT` | `icmp` / `0` | Overrides YAML `probe_type` (`icmp`, `tcp`, `http`, `https`, `dns`) and `probe_port` |
| `BGP_ASN` / `BGP_PEER` | `65001` / `10.10.10.12` | Overrides FRRouting BGP ASN and peer IP |
| `AGENT_IP` / `AGENT_REGION` | `127.0.0.1` / `local-node` | Overrides reported agent IP and region metadata |
| `CA_CERT_PATH` | *(unset)* | Optional PEM CA bundle merged into the system TLS root pool (TLS 1.2+) |
| `ANONYMIZE_LOCAL_IP` | `false` | Set `true` to omit local IP from registration frames |
| `DEFAULT_SAFETY_FUSE_SEC` | `15` | Default autonomous rollback window in seconds |
| `DISCONNECT_ROLLBACK_SEC` | `15` | Max wait before auto-rollback after C2 disconnect during an active fault |
| `ALLOW_UNBOUNDED_FAULTS` | `false` | Must be `true` (with `DEFAULT_SAFETY_FUSE_SEC=0`) to allow unbounded `duration_sec: 0` faults |
| `CHAOS_DISK_DIR` | `/tmp/healtest-chaos-fill` | Managed scratch directory for `fill_disk` and `stress_disk_io` (non-system paths only) |
| `ALLOWED_KILL_PROCESSES` | *(empty — fail closed)* | Comma-separated process names explicitly opted in for `kill_process` (never overrides the hardcoded critical-daemon denylist) |
| `AGENT_MODE` / `--k8s` | `host` | Set `kubernetes` (or pass `--k8s`) to enable the optional Kubernetes fault runner (`host` initializes zero K8s clients) |
| `K8S_ALLOWED_NAMESPACES` | *(unset)* | Comma-separated opt-in namespace allowlist in Kubernetes mode (never overrides the hardcoded `kube-system`/`kube-public`/`kube-node-lease` denylist) |
| `POD_NAME` / `POD_NAMESPACE` / `NODE_NAME` | *(Downward API)* | In-cluster pod identity used to block self-targeting and scope discovery/faults to the local node |
| `K8S_CLUSTER_NAME` | *(unset)* | Optional cluster identifier attached to `K8sPodInfo` and `K8sInventoryFrame` |

## Optional Kubernetes Mode & Helm Chart

When running on Kubernetes (`k3s`, `kind`, EKS, GKE), enable `AGENT_MODE=kubernetes` (or `--k8s`) to reuse the same outbound-only `wss://` channel and autonomous `SafetyFuseManager` without deploying cluster CRD operators:

- **Immutable Safety Guard:** Always rejects `kube-system`, `kube-public`, `kube-node-lease`, the agent's own `POD_NAME`, `hostNetwork` pods for netem, and any namespace outside `K8S_ALLOWED_NAMESPACES`.
- **Supported K8s Fault Actions:** `k8s_pod_kill`, `k8s_container_pause` / `k8s_container_unpause` (cgroup v2 `cgroup.freeze`, auto-thawed by `SafetyFuseManager`), and `k8s_pod_netem` / `k8s_clear_pod_netem` (pod netns `tc netem delay`/`loss`, auto-cleared by `SafetyFuseManager`).
- **Least-Privilege DaemonSet Helm Chart:** See [`deploy/helm/healtest-agent/README.md`](./deploy/helm/healtest-agent/README.md) for installation, `existingSecret`, private GHCR `imagePullSecrets`, and RBAC audit details.

## Pre-Built Multi-Arch GHCR Container Images

Multi-architecture images (`linux/amd64` and `linux/arm64`, including Raspberry Pi 5) are built and published via `.github/workflows/release.yml` to **`ghcr.io/healtest/chaos-agent`**:

| Tag Pattern | Description |
| :--- | :--- |
| `latest` | Latest verified commit on the default branch (`main`) |
| `vX.Y.Z` / `X.Y.Z` | Immutable semantic version release tag (e.g., `v0.1.0`, `0.1.0`) |
| `X.Y` | Floating minor release tag (e.g., `0.1`) |
| `sha-<short>` | Exact Git commit SHA tag for deterministic pinning |

Inspect published multi-arch manifests:

```bash
docker buildx imagetools inspect ghcr.io/healtest/chaos-agent:latest
```

Run a remote agent with zero mounted config files:

```bash
docker run -d \
  --cap-add=NET_ADMIN --cap-add=NET_RAW \
  --network=host \
  --restart=unless-stopped \
  -e C2_URL="wss://<YOUR_C2_HOST>/ws/agent" \
  -e HEALTEST_API_KEY="<YOUR_AGENT_API_KEY>" \
  -e AGENT_NAME="edge-node-1" \
  -e TARGET_IP="9.9.9.9" \
  ghcr.io/healtest/chaos-agent:latest
```

## Quickstart (Local Development)

### Prerequisites

- Go `1.26.5+` (and `gcc` for `CGO_ENABLED=1 go test -race`)
- Linux with `iproute2` (`tc`), `iptables`, and `iputils-ping` for live fault execution

### Configure

```bash
cp .env.example .env
```

### Build & Test

```bash
go vet ./...
go build ./...
CGO_ENABLED=1 go test -race ./...
bash tests/protocol_test.sh
```

`tests/protocol_test.sh` runs safely as a non-root user (dry-run syntax checks plus `pkg/protocol` race tests) and executes live `tc`/`iptables` checks with clean teardown when run as `root`.

### Local Container Build & Verification

```bash
docker build -t chaos-agent-local .
docker run --rm --entrypoint test chaos-agent-local -f /etc/ssl/certs/ca-certificates.crt
docker run --rm --entrypoint test chaos-agent-local -f /app/config.yaml
```

## Governance & Legal

- [LICENSE](./LICENSE) — Apache License 2.0
- [SECURITY.md](./SECURITY.md) — Vulnerability disclosure policy and threat model
- [CONTRIBUTING.md](./CONTRIBUTING.md) — Development workflow, testing standards, and DCO
- [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md) — Dependency licenses and FRRouting GPL-2.0 CLI-only boundary
