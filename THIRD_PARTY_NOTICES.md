# Third-Party Open-Source Notices

`HealTest/chaos-agent` is licensed under the [Apache License 2.0](./LICENSE). It depends on or interoperates with the third-party open-source components listed below. All rights remain with their respective copyright holders under their original licenses.

## Go Dependencies

| Component | Version | License | Upstream / Attribution |
| :--- | :--- | :--- | :--- |
| **Go Standard Library** | Go 1.26.5 | BSD-3-Clause | Copyright (c) The Go Authors |
| **Gorilla WebSocket** (`github.com/gorilla/websocket`) | `v1.5.3` | BSD-2-Clause | Copyright (c) The Gorilla WebSocket Authors |
| **go-yaml** (`gopkg.in/yaml.v3`) | `v3.0.1` | MIT / Apache-2.0 | Copyright (c) Canonical Ltd. and contributors |
| **Kubernetes Client Go** (`k8s.io/client-go`) | `v0.32.3` | Apache-2.0 | Copyright (c) The Kubernetes Authors |
| **Kubernetes API Machinery** (`k8s.io/apimachinery`) | `v0.32.3` | Apache-2.0 | Copyright (c) The Kubernetes Authors |
| **Kubernetes Core API** (`k8s.io/api`) | `v0.32.3` | Apache-2.0 | Copyright (c) The Kubernetes Authors |

## FRRouting (FRR) GPL-2.0 Boundary Statement

- **Component:** FRRouting (FRR) — licensed under **GNU General Public License v2.0 (GPL-2.0-or-later)**.
- **Strict CLI-Only Separation:** `network/bgp.go` interacts with FRRouting exclusively by executing the `vtysh` command-line utility (`vtysh` or `docker exec router-1 vtysh`) as a separate OS subprocess over standard process pipes. `HealTest/chaos-agent` **never** statically or dynamically links against FRRouting libraries and **never** includes or derives from FRRouting source code. This process boundary preserves the Apache License 2.0 licensing of `HealTest/chaos-agent`.

## Container Runtime Packages

When built using the repository [`Dockerfile`](./Dockerfile), the resulting container image is based on `debian:bookworm-slim` and installs standard Linux networking utilities (`iputils-ping`, `iptables`, `iproute2`, `docker.io`) from Debian repositories under their respective upstream open-source licenses.

## Upstream License References

Full license texts for SPDX identifiers referenced above (`Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `MIT`, `GPL-2.0-or-later`) are available at `https://spdx.org/licenses/` and within each module's `LICENSE` file in the Go module cache.
