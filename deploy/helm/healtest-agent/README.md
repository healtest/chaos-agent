# HealTest Chaos Agent Helm Chart (`healtest-agent`)

Least-privilege Helm v3 DaemonSet chart for deploying `ghcr.io/healtest/chaos-agent` in optional Kubernetes mode (`AGENT_MODE=kubernetes`) across `linux/amd64` and `linux/arm64` nodes (`k3s`, `kind`, EKS, GKE).

## Security & Least-Privilege RBAC Audit Summary

| Audit Control | Default Behavior |
| :--- | :--- |
| **RBAC Scope** | Namespace-scoped `Role` + `RoleBinding` created **only** inside each namespace listed in `kubernetes.targetNamespaces` (`["healtest-demo"]` by default). |
| **RBAC Rules** | Core API group `""`, resource `pods`, verbs `get`, `list`, `watch`, `delete` ONLY. Zero `secrets`, `nodes`, `deployments`, or `cluster-admin` permissions. |
| **Protected Namespace Guard** | Both Helm rendering (`templates/_helpers.tpl`) and the Go binary unconditionally refuse `kube-system`, `kube-public`, and `kube-node-lease`. |
| **Empty Allowlist Guard** | Helm refuses an empty `kubernetes.targetNamespaces` list unless `rbac.clusterWide=true` is explicitly toggled. |
| **Container `securityContext`** | `privileged: false`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `capabilities.add: ["NET_ADMIN", "NET_RAW"]`. |
| **Control-Plane Transport** | Outbound-only `wss://` (zero inbound Service/ports); plaintext `ws://` rejected unless `c2.allowInsecureWs=true`. |
| **Secret Handling** | API key is never embedded in `values.yaml`; referenced exclusively via `c2.existingSecret` (`secretKeyRef`). |
| **Registry Hygiene** | Pulls strictly from `ghcr.io/healtest/chaos-agent` (multi-arch `amd64` + `arm64`, zero unauthenticated `docker.io`). |

## Prerequisites

### 1. Create the Agent API Key Secret (`existingSecret`)

```bash
kubectl create namespace healtest-system
kubectl -n healtest-system create secret generic healtest-agent-key \
  --from-literal=HEALTEST_API_KEY='<your-healtest-agent-api-key>'
```

### 2. Create a Private GHCR Image Pull Secret (if `ghcr.io/healtest/chaos-agent` is private)

```bash
kubectl -n healtest-system create secret docker-registry ghcr-pull-secret \
  --docker-server=ghcr.io \
  --docker-username='<github-username>' \
  --docker-password='<github-pat-read-packages>'
```

### 3. Ensure Target Workloads Namespace Exists

```bash
kubectl create namespace healtest-demo
```

## Install with Helm

```bash
helm upgrade --install healtest ./deploy/helm/healtest-agent \
  --namespace healtest-system \
  --set c2.url="wss://c2.example.com/ws/agent" \
  --set c2.existingSecret="healtest-agent-key" \
  --set 'imagePullSecrets[0].name=ghcr-pull-secret' \
  --set 'kubernetes.targetNamespaces={healtest-demo}'
```

### Custom CA Bundle for Self-Signed / Private PKI `wss://`

```bash
kubectl -n healtest-system create configmap healtest-c2-ca --from-file=ca.crt=./ca.pem
helm upgrade --install healtest ./deploy/helm/healtest-agent \
  --namespace healtest-system \
  --reuse-values \
  --set c2.caCertConfigMap="healtest-c2-ca"
```

### Opting In to Local-Node Container Pause & Pod Netem

By default the DaemonSet runs unprivileged (`privileged: false`, `hostPID: false`, `mountCgroupFs: false`), which is sufficient for pod discovery and `k8s_pod_kill`. If you want to execute node-local `k8s_pod_netem` (entering pod netns via `/proc/<pid>/ns/net`) or `k8s_container_pause` (writing cgroup v2 `cgroup.freeze`), explicitly enable only what you need:

```bash
helm upgrade healtest ./deploy/helm/healtest-agent \
  --namespace healtest-system \
  --reuse-values \
  --set hostPID=true \
  --set mountCgroupFs=true \
  --set securityContext.privileged=true
```

## Local Validation

```bash
helm lint deploy/helm/healtest-agent
helm template healtest deploy/helm/healtest-agent --set c2.existingSecret=demo-key
```
