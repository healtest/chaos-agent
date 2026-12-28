# AGENTS.md — HealTest Chaos Agent

`HealTest/chaos-agent` is the open-edge (Apache 2.0) Linux chaos engineering daemon and shared Go wire-protocol module (`pkg/protocol`) for **HealTest**. It establishes an outbound-only WebSocket (`wss://`) connection to the proprietary `HealTest/core` C2 control plane, executes bounded network/BGP/host/L7 faults with an autonomous safety fuse, and streams multi-protocol synthetic probe and mesh telemetry.

*(Phase 2 progress: `pkg/protocol`, baked config & `wss://` hardening, `safety/fuse.go` dead-man's switch, steady-state assertion probes & `AssertionFrame` (`US-P2-22`), pure-Go host CPU/memory/disk/process chaos (`US-P2-25`–`US-P2-27`), L7 DNS `NXDOMAIN`/timeout & port-scoped TCP faults (`US-P2-28`), and multi-arch GHCR `ci.yml`/`release.yml` are implemented. Upcoming Phase 2 modules: optional Kubernetes mode `US-P2-37`–`US-P2-38`.)*

## Directory Map
- `LICENSE` — Apache License 2.0 (preserve untouched).
- `go.mod` / `go.sum` — Go 1.26.5 module (`github.com/HealTest/chaos-agent`; keep casing consistent with `c2-server/go.mod` and `GOPRIVATE`).
- `main.go` / `main_test.go` — Agent entrypoint, env-over-YAML config loader (`--config`/`CONFIG_PATH`, `AGENT_NAME`, `TARGET_IP`, `TARGETS`, `BGP_ASN`, `BGP_PEER`, `AGENT_IP`, `AGENT_REGION`, `PROBE_TYPE`, `PROBE_PORT`, `ANONYMIZE_LOCAL_IP`, `CHAOS_DISK_DIR`, `ALLOWED_KILL_PROCESSES`), fail-closed `wss://` & API key validation (`--allow-insecure-ws` / `ALLOW_INSECURE_WS`, `C2_API_KEY` / `HEALTEST_API_KEY`), capped exponential backoff (`1s` → `30s` with `±20%` jitter), startup orphan cleanup, `SIGTERM`/`SIGINT` graceful shutdown, thread-safe `wsSession`, and command dispatch.
- `config.yaml` — Sensible baked-in container defaults (`8.8.8.8`, `8.8.4.4`, `9.9.9.9`, `probe_type: icmp`), overridable via environment variables so Compose stacks never require host bind mounts.
- `Dockerfile` — Multi-arch (`linux/amd64`, `linux/arm64`) multi-stage build (`mirror.gcr.io/library/golang:bookworm AS builder` with `-ldflags="-s -w"` → `mirror.gcr.io/library/debian:bookworm-slim` with `ca-certificates`, `iputils-ping`, `iptables`, `iproute2`, `docker.io` and baked `/app/config.yaml`).
- `pkg/protocol/` — Canonical shared WebSocket/JSON wire contract (`AgentHello`, `FaultCommand` with `set_assertions`/`clear_assertions`, host CPU/memory/disk/`kill_process`, and L7 DNS `nxdomain`/port-scoped `inject_tcp_fault`/`clear_tcp_fault` actions & fields, `TelemetryFrame`, `ProbeResult` with `DNSAnswers`, `PathHop`, `RollbackAck`, `AssertionSpec`, `AssertionResult`, `AssertionFrame`, mesh structs, `ValidateProtocolVersion`) imported by both `chaos-agent` and the HealTest C2 control plane.
- `network/` — Concurrent multi-protocol synthetic probes (`icmp`/`tcp`/`http`/`dns` with resolved IP answer capture), steady-state assertion evaluation (`EvaluateAssertion`, `RunAssertionsConcurrently`), `TracePath` hop tracer, FRRouting `vtysh` BGP management (`bgp.go`), and L7 DNS `NXDOMAIN`/timeout + port-scoped TCP drop/reset faults (`l7_faults.go`, `l7_faults_test.go`).
- `mesh/` — Pairwise peer-to-peer latency, packet loss, and jitter probing across connected agents.
- `safety/` — `SafetyFuseManager` (`fuse.go`, `fuse_test.go`): autonomous agent-side dead-man's switch (`DEFAULT_SAFETY_FUSE_SEC`, default `15s`), C2-disconnect auto-rollback (`DISCONNECT_ROLLBACK_SEC`, default `15s`), extensible cleanup hook registry, `RollbackAck` queuing/delivery (`EmitAck`), and startup/shutdown rollback coordination.
- `host/` — Pure-Go host resource & process chaos primitives (`stress.go`, `stress_test.go`, `disk.go`, `disk_test.go`, `process.go`, `process_test.go`): duty-cycled CPU burn (`stress_cpu`), cgroup/procfs-capped memory stress (`stress_memory`, immutable `<= 85%` RAM cap), rolling-file disk I/O pressure (`stress_disk_io`), `Statfs`-guarded safe temp disk fill (`fill_disk` in `/tmp/healtest-chaos-fill/` or validated `CHAOS_DISK_DIR` with `>= 10%` / `256 MB` floor & startup orphan sweep), and fail-closed allowlisted process termination (`kill_process`) with hardcoded critical-daemon denylist.
- `k8s/` & `deploy/helm/healtest-agent/` *(Optional Phase 2.5, P2)* — Opt-in Kubernetes mode (`AGENT_MODE=kubernetes`) and least-privilege DaemonSet Helm chart.
- `tests/protocol_test.sh` — Dry-run (non-root) and live kernel (root) verification suite for `tc`, `iptables`, and `pkg/protocol`.
- `.github/workflows/` — `ci.yml` (`gofmt`, `go vet`, `-race` tests, `protocol_test.sh`, local Docker build + `/etc/ssl/certs/ca-certificates.crt` & `/app/config.yaml` checks) and `release.yml` (test-gated multi-arch `amd64`/`arm64` GHCR push to `ghcr.io/healtest/chaos-agent` with `vX.Y.Z`/`X.Y.Z`/`X.Y`/`latest`/`sha-*` tags + guarded GHCR cleanup).

## Setup, Build & Verification Commands
- Build & race test: `go vet ./... && go build ./... && CGO_ENABLED=1 go test -race ./...`
- Protocol verification (non-root dry-run or root live): `bash tests/protocol_test.sh`
- Local container build: `docker build -t chaos-agent-local .`
- Helm validation *(once `deploy/helm/` exists)*: `helm lint deploy/helm/healtest-agent && helm template test deploy/helm/healtest-agent --set c2.existingSecret=demo-secret > /dev/null`

## Code Style & Conventions
- Standard `gofmt`, concise package-level doc comments, and table-driven unit tests using interfaces/mocks for OS commands, `/proc`, and Kubernetes clients so `CGO_ENABLED=1 go test -race ./...` runs cleanly without root privileges.
- Prefer **pure Go** over installing extra runtime binaries (never add `stress-ng` or heavy system packages to the slim Debian image).
- Strictly sanitize every IP, hostname, port, domain, and process name before passing arguments to `exec.Command` (avoid shell interpolation where direct argument slices work).
- Keep `pkg/protocol` JSON tags backward-compatible (`AgentID`, `TargetIP`, `Status`, `Latency`, `ActivePeers`, `ActiveNextHop`, `ActivePath`, `type: "registration"`, etc.) and version protocol changes cleanly (`ProtocolVersion`).

## Guardrails & Definition of Done
- **Skills & `ponytail`**: Check available skills before starting a task and load any relevant skill. Use the `ponytail` skill to keep changes minimal, direct, and free of over-engineering.
- **Transport & Config Hardening**: Enforce `wss://` by default (reject `ws://` unless `--allow-insecure-ws` / `ALLOW_INSECURE_WS=true` is explicitly set). Always include `ca-certificates` in the runtime image alongside `CA_CERT_PATH` custom CA support and `ANONYMIZE_LOCAL_IP` edge anonymization. Never hardcode fallback API keys in code.
- **Autonomous Fail-Safe & Control-Plane Protection**:
  - Always preserve C2 control-plane TCP connectivity (`iptables -I OUTPUT 1 -d <c2Host> -p tcp --dport <c2Port> -j ACCEPT`) before any traffic-drop or TCP-fault rule; refuse TCP faults targeting the active C2 host:port.
  - Every fault primitive (network, BGP, CPU, memory, disk, L7, K8s) MUST wire into `SafetyFuseManager` (default `15s` auto-rollback + C2 disconnect rollback + `SIGTERM`/`SIGINT` cleanup + startup orphan cleanup).
  - Hardcoded immutable safety ceilings: memory stress `<= 85%` available RAM; temp disk fill keeps `>= 10%` (min `256 MB`) free and writes only inside `/tmp/healtest-chaos-fill/`; process termination fails closed (`ALLOWED_KILL_PROCESSES` empty by default) and unconditionally blocks PID `<= 1`, self/ppid, `init`, `systemd`, `sshd`, `dockerd`, `containerd`, `kubelet`, `chaos-agent`, `healtest-c2`, and FRR daemons; K8s mode unconditionally blocks `kube-system`, `kube-public`, `kube-node-lease`, and its own pod.
- **Avoid Unauthenticated Docker Hub (`docker.io`) Pulls**: Always use `mirror.gcr.io/library/golang:bookworm`, `mirror.gcr.io/library/debian:bookworm-slim`, `mirror.gcr.io/tonistiigi/binfmt:latest`, `mirror.gcr.io/moby/buildkit:buildx-stable-1` (with `docker.io` → `mirror.gcr.io` mirror), and `ghcr.io`.
- **Multi-Arch (`linux/amd64` + `linux/arm64`)**: Everything must build and run cleanly on both `x86_64` servers and Raspberry Pi 5 (`arm64`) with zero paid cloud dependencies. Note that `HealTest/chaos-agent` is NEVER cloned on the Pi 5—Pi 5 pulls `ghcr.io/healtest/chaos-agent:<tag>` instead.
- **FRRouting GPL-2.0 Separation (`THIRD_PARTY_NOTICES.md`)**: Communicate with FRRouting strictly via CLI subprocess (`vtysh` / `docker exec router-1 vtysh`). Never statically or dynamically link FRR libraries or copy GPL-2.0 source into this Apache 2.0 repo.
- **Public-Ready Confidentiality**: Never link to the private `HealTest/core` repository, and never commit `.env` files, real API keys, real IPs, personal emails, kubeconfigs, or compiled binaries.
- **Keep `AGENTS.md` Dynamic**: Update this file whenever packages, wire frames, env vars, scripts, or CI workflows change.
- **Before Finishing Any Task**: Run `go vet ./... && go build ./... && CGO_ENABLED=1 go test -race ./... && bash tests/protocol_test.sh` (and `docker build` / `helm lint` when Dockerfiles or charts changed) and resolve all errors.

## Git Commit Output Rule
- Whenever you create, edit, or delete files in this repository, do not run `git commit` yourself unless I explicitly ask.
- Instead, always end your reply with one single copy-pasteable bash block containing very small, atomic, finely separated `git add <files> && git commit -m "..."` commands covering all current uncommitted changes.
- Keep each commit strictly focused on one single micro-concern (typically 1–5 closely related files max): separate `pkg/protocol`, distinct fault packages (`network/`, `safety/`, `host/`, `k8s/`), Docker/Helm manifests, CI workflows, tests, and docs into their own commits rather than bundling 6+ files together.
