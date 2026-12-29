package k8s

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/HealTest/chaos-agent/pkg/protocol"
)

type mockPauser struct {
	mu       sync.Mutex
	paused   []ContainerTarget
	unpaused []ContainerTarget
	active   map[string]bool
}

func newMockPauser() *mockPauser {
	return &mockPauser{active: make(map[string]bool)}
}

func (m *mockPauser) Pause(_ context.Context, target ContainerTarget) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.paused = append(m.paused, target)
	m.active[target.containerKey()] = true
	return nil
}

func (m *mockPauser) Unpause(_ context.Context, target ContainerTarget) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.unpaused = append(m.unpaused, target)
	delete(m.active, target.containerKey())
	return nil
}

type mockNetem struct {
	mu      sync.Mutex
	applied []struct {
		target ContainerTarget
		spec   PodNetemSpec
	}
	cleared []ContainerTarget
	active  map[string]PodNetemSpec
}

func newMockNetem() *mockNetem {
	return &mockNetem{active: make(map[string]PodNetemSpec)}
}

func (m *mockNetem) Apply(_ context.Context, target ContainerTarget, spec PodNetemSpec) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.applied = append(m.applied, struct {
		target ContainerTarget
		spec   PodNetemSpec
	}{target: target, spec: spec})
	m.active[target.podKey()] = spec
	return nil
}

func (m *mockNetem) Clear(_ context.Context, target ContainerTarget) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleared = append(m.cleared, target)
	delete(m.active, target.podKey())
	return nil
}

func makePod(ns, name, node, podIP, cid string, labels map[string]string, hostNet bool) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      name,
			UID:       types.UID("uid-" + ns + "-" + name),
			Labels:    labels,
		},
		Spec: corev1.PodSpec{
			NodeName:    node,
			HostNetwork: hostNet,
			Containers: []corev1.Container{
				{Name: "app", Image: "ghcr.io/healtest/demo:latest"},
			},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			PodIP: podIP,
			ContainerStatuses: []corev1.ContainerStatus{
				{
					Name:        "app",
					ContainerID: "containerd://" + cid,
				},
			},
		},
	}
}

func TestProtectedNamespacesAndSelfPodRejection(t *testing.T) {
	client := fake.NewSimpleClientset(
		makePod("kube-system", "coredns-1", "node-a", "10.42.0.2", "cid-coredns", map[string]string{"k8s-app": "kube-dns"}, false),
		makePod("kube-public", "pub-pod", "node-a", "10.42.0.3", "cid-pub", nil, false),
		makePod("kube-node-lease", "lease-pod", "node-a", "10.42.0.4", "cid-lease", nil, false),
		makePod("healtest-demo", "healtest-agent-xyz", "node-a", "10.42.0.5", "cid-self", map[string]string{"app": "healtest-agent"}, false),
		makePod("healtest-demo", "payments-1", "node-a", "10.42.0.10", "cid-pay1", map[string]string{"app": "payments"}, false),
	)

	// Even if protected namespaces are mistakenly added to AllowedNamespaces, immutable guard must reject them.
	cfg := Config{
		ClusterName:       "k3s-dev",
		PodNamespace:      "healtest-demo",
		PodName:           "healtest-agent-xyz",
		NodeName:          "node-a",
		AllowedNamespaces: []string{"kube-system", "kube-public", "kube-node-lease", "healtest-demo"},
	}
	pauser := newMockPauser()
	netem := newMockNetem()
	runner := NewRunnerWithExecutors(client, cfg, pauser, netem)
	ctx := context.Background()

	blockedTargets := []struct {
		name string
		ns   string
		pod  string
	}{
		{name: "kube-system", ns: "kube-system", pod: "coredns-1"},
		{name: "kube-public", ns: "kube-public", pod: "pub-pod"},
		{name: "kube-node-lease", ns: "kube-node-lease", pod: "lease-pod"},
		{name: "self pod", ns: "healtest-demo", pod: "healtest-agent-xyz"},
	}

	for _, tc := range blockedTargets {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := runner.KillPod(ctx, tc.ns, tc.pod, "", nil); err == nil {
				t.Fatalf("KillPod(%s/%s) succeeded; expected rejection", tc.ns, tc.pod)
			}
			if _, err := runner.PauseContainer(ctx, tc.ns, tc.pod, "", "app"); err == nil {
				t.Fatalf("PauseContainer(%s/%s) succeeded; expected rejection", tc.ns, tc.pod)
			}
			if _, err := runner.ApplyPodNetem(ctx, tc.ns, tc.pod, "", PodNetemSpec{LatencyMs: 50}); err == nil {
				t.Fatalf("ApplyPodNetem(%s/%s) succeeded; expected rejection", tc.ns, tc.pod)
			}
			// Verify pod still exists in fake cluster.
			if _, err := client.CoreV1().Pods(tc.ns).Get(ctx, tc.pod, metav1.GetOptions{}); err != nil {
				t.Fatalf("protected pod %s/%s should still exist: %v", tc.ns, tc.pod, err)
			}
		})
	}

	// Selector matching only self pod must also fail safely.
	if _, err := runner.KillPod(ctx, "healtest-demo", "", "app=healtest-agent", nil); err == nil {
		t.Fatal("expected label selector matching only self pod to be rejected")
	}
	if len(pauser.paused) != 0 || len(netem.applied) != 0 {
		t.Fatalf("expected zero executor invocations for blocked targets, got paused=%d netem=%d", len(pauser.paused), len(netem.applied))
	}
}

func TestNamespaceAllowlistEnforcement(t *testing.T) {
	client := fake.NewSimpleClientset(
		makePod("healtest-demo", "demo-api", "node-a", "10.42.0.10", "cid-demo", map[string]string{"app": "demo"}, false),
		makePod("production", "checkout-api", "node-a", "10.42.0.20", "cid-prod", map[string]string{"app": "checkout"}, false),
	)

	runner := NewRunnerWithExecutors(client, Config{
		PodNamespace:      "healtest-system",
		PodName:           "healtest-agent-1",
		NodeName:          "node-a",
		AllowedNamespaces: []string{"healtest-demo"},
	}, newMockPauser(), newMockNetem())

	ctx := context.Background()
	if _, err := runner.KillPod(ctx, "production", "checkout-api", "", nil); err == nil {
		t.Fatal("expected KillPod outside K8S_ALLOWED_NAMESPACES to be rejected")
	}
	if _, err := runner.PauseContainer(ctx, "production", "checkout-api", "", "app"); err == nil {
		t.Fatal("expected PauseContainer outside K8S_ALLOWED_NAMESPACES to be rejected")
	}
	if _, err := runner.ApplyPodNetem(ctx, "production", "checkout-api", "", PodNetemSpec{LatencyMs: 100}); err == nil {
		t.Fatal("expected ApplyPodNetem outside K8S_ALLOWED_NAMESPACES to be rejected")
	}

	// Ensure production pod remained untouched.
	if _, err := client.CoreV1().Pods("production").Get(ctx, "checkout-api", metav1.GetOptions{}); err != nil {
		t.Fatalf("non-allowlisted pod should not be deleted: %v", err)
	}
}

func TestKillPod_DeletesOnlyTargetedAllowedPod(t *testing.T) {
	client := fake.NewSimpleClientset(
		makePod("kube-system", "coredns-1", "node-a", "10.42.0.2", "cid-dns", nil, false),
		makePod("healtest-demo", "web-1", "node-a", "10.42.0.11", "cid-web1", map[string]string{"app": "web"}, false),
		makePod("healtest-demo", "web-2", "node-a", "10.42.0.12", "cid-web2", map[string]string{"app": "web"}, false),
	)

	runner := NewRunnerWithExecutors(client, Config{
		ClusterName:       "staging",
		PodNamespace:      "healtest-system",
		PodName:           "healtest-agent-1",
		NodeName:          "node-a",
		AllowedNamespaces: []string{"healtest-demo"},
	}, newMockPauser(), newMockNetem())

	ctx := context.Background()

	// kube-system is rejected.
	if _, err := runner.KillPod(ctx, "kube-system", "coredns-1", "", nil); err == nil {
		t.Fatal("expected kube-system KillPod rejection")
	}

	// Targeted pod in healtest-demo is deleted cleanly.
	killed, err := runner.KillPod(ctx, "healtest-demo", "web-1", "", nil)
	if err != nil {
		t.Fatalf("KillPod(healtest-demo/web-1) unexpected error: %v", err)
	}
	if killed.Namespace != "healtest-demo" || killed.PodName != "web-1" || killed.Cluster != "staging" {
		t.Fatalf("unexpected killed pod info: %+v", killed)
	}

	if _, err := client.CoreV1().Pods("healtest-demo").Get(ctx, "web-1", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected web-1 to be deleted, got err=%v", err)
	}
	if _, err := client.CoreV1().Pods("healtest-demo").Get(ctx, "web-2", metav1.GetOptions{}); err != nil {
		t.Fatalf("expected sibling pod web-2 to remain untouched: %v", err)
	}
	if _, err := client.CoreV1().Pods("kube-system").Get(ctx, "coredns-1", metav1.GetOptions{}); err != nil {
		t.Fatalf("expected kube-system pod to remain untouched: %v", err)
	}

	// Selector-based kill deletes remaining matched pod.
	killedBySel, err := runner.KillPod(ctx, "healtest-demo", "", "app=web", nil)
	if err != nil {
		t.Fatalf("KillPod by label selector unexpected error: %v", err)
	}
	if killedBySel.PodName != "web-2" {
		t.Fatalf("expected selector to delete web-2, got %q", killedBySel.PodName)
	}
}

func TestContainerPauseAndPodNetem_ExecutorsAndCleanupAll(t *testing.T) {
	client := fake.NewSimpleClientset(
		makePod("healtest-demo", "api-1", "node-a", "10.42.0.15", "aaaa1111bbbb2222", map[string]string{"app": "api"}, false),
		makePod("healtest-demo", "worker-1", "node-a", "10.42.0.16", "cccc3333dddd4444", map[string]string{"app": "worker"}, false),
		makePod("healtest-demo", "remote-pod", "node-b", "10.42.1.5", "eeee5555ffff6666", map[string]string{"app": "remote"}, false),
		makePod("healtest-demo", "hostnet-pod", "node-a", "192.168.1.10", "7777888899990000", map[string]string{"app": "hostnet"}, true),
	)

	pauser := newMockPauser()
	netem := newMockNetem()
	runner := NewRunnerWithExecutors(client, Config{
		PodNamespace:      "healtest-system",
		PodName:           "healtest-agent-a",
		NodeName:          "node-a",
		AllowedNamespaces: []string{"healtest-demo"},
	}, pauser, netem)

	ctx := context.Background()

	// Remote-node pod must be rejected for node-local pause and netem.
	if _, err := runner.PauseContainer(ctx, "healtest-demo", "remote-pod", "", "app"); err == nil {
		t.Fatal("expected remote-node pod pause rejection")
	}
	if _, err := runner.ApplyPodNetem(ctx, "healtest-demo", "remote-pod", "", PodNetemSpec{LatencyMs: 80}); err == nil {
		t.Fatal("expected remote-node pod netem rejection")
	}

	// hostNetwork pod must be rejected for pod netem to preserve C2 host connectivity.
	if _, err := runner.ApplyPodNetem(ctx, "healtest-demo", "hostnet-pod", "", PodNetemSpec{LatencyMs: 80}); err == nil {
		t.Fatal("expected hostNetwork pod netem rejection")
	}

	// Pause two containers and apply netem to two pods.
	t1, err := runner.PauseContainer(ctx, "healtest-demo", "api-1", "", "app")
	if err != nil {
		t.Fatalf("PauseContainer(api-1): %v", err)
	}
	if t1.ContainerID != "aaaa1111bbbb2222" {
		t.Fatalf("expected stripped container ID aaaa1111bbbb2222, got %q", t1.ContainerID)
	}
	if _, err := runner.PauseContainer(ctx, "healtest-demo", "", "app=worker", ""); err != nil {
		t.Fatalf("PauseContainer(selector worker): %v", err)
	}
	if _, err := runner.ApplyPodNetem(ctx, "healtest-demo", "api-1", "", PodNetemSpec{LatencyMs: 120, LossPct: 5}); err != nil {
		t.Fatalf("ApplyPodNetem(api-1): %v", err)
	}
	if _, err := runner.ApplyPodNetem(ctx, "healtest-demo", "worker-1", "", PodNetemSpec{LossPct: 10}); err != nil {
		t.Fatalf("ApplyPodNetem(worker-1): %v", err)
	}

	if runner.ActivePausedCount() != 2 || runner.ActiveNetemCount() != 2 {
		t.Fatalf("expected 2 paused and 2 netem active, got paused=%d netem=%d", runner.ActivePausedCount(), runner.ActiveNetemCount())
	}

	// CleanupAll must thaw 100% of paused containers and clear 100% of pod netem qdiscs.
	if err := runner.CleanupAll(); err != nil {
		t.Fatalf("CleanupAll failed: %v", err)
	}
	if runner.ActivePausedCount() != 0 || runner.ActiveNetemCount() != 0 {
		t.Fatalf("expected 0 active faults after CleanupAll, got paused=%d netem=%d", runner.ActivePausedCount(), runner.ActiveNetemCount())
	}
	if len(pauser.active) != 0 || len(netem.active) != 0 {
		t.Fatalf("expected mock executors 100%% rolled back, got pausedActive=%v netemActive=%v", pauser.active, netem.active)
	}
	if len(pauser.unpaused) != 2 || len(netem.cleared) != 2 {
		t.Fatalf("expected 2 unpauses and 2 netem clears, got unpaused=%d cleared=%d", len(pauser.unpaused), len(netem.cleared))
	}

	// Explicit UnpauseContainer and ClearPodNetem also work individually.
	if _, err := runner.PauseContainer(ctx, "healtest-demo", "api-1", "", "app"); err != nil {
		t.Fatalf("re-pause api-1: %v", err)
	}
	if n, err := runner.UnpauseContainer(ctx, "healtest-demo", "api-1", "", "app"); err != nil || n != 1 {
		t.Fatalf("UnpauseContainer(api-1) got n=%d err=%v", n, err)
	}
	if _, err := runner.ApplyPodNetem(ctx, "healtest-demo", "api-1", "", PodNetemSpec{LatencyMs: 50}); err != nil {
		t.Fatalf("re-apply netem api-1: %v", err)
	}
	if n, err := runner.ClearPodNetem(ctx, "healtest-demo", "api-1", ""); err != nil || n != 1 {
		t.Fatalf("ClearPodNetem(api-1) got n=%d err=%v", n, err)
	}
	if runner.ActivePausedCount() != 0 || runner.ActiveNetemCount() != 0 {
		t.Fatalf("expected 0 active after explicit clears, got paused=%d netem=%d", runner.ActivePausedCount(), runner.ActiveNetemCount())
	}
}

func TestDiscoverPods_FiltersProtectedSelfAndRemoteNodes(t *testing.T) {
	client := fake.NewSimpleClientset(
		makePod("kube-system", "coredns", "node-a", "10.42.0.2", "cid-1", nil, false),
		makePod("kube-public", "pub", "node-a", "10.42.0.3", "cid-2", nil, false),
		makePod("kube-node-lease", "lease", "node-a", "10.42.0.4", "cid-3", nil, false),
		makePod("healtest-demo", "healtest-agent-a", "node-a", "10.42.0.5", "cid-self", nil, false),
		makePod("healtest-demo", "app-local", "node-a", "10.42.0.10", "cid-local", map[string]string{"app": "demo"}, false),
		makePod("healtest-demo", "app-remote", "node-b", "10.42.1.10", "cid-remote", map[string]string{"app": "demo"}, false),
		makePod("other-ns", "other-local", "node-a", "10.42.0.11", "cid-other", nil, false),
	)

	runner := NewRunnerWithExecutors(client, Config{
		ClusterName:       "pi5-k3s",
		PodNamespace:      "healtest-demo",
		PodName:           "healtest-agent-a",
		NodeName:          "node-a",
		AllowedNamespaces: []string{"healtest-demo", "kube-system"},
	}, newMockPauser(), newMockNetem())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pods, err := runner.DiscoverPods(ctx)
	if err != nil {
		t.Fatalf("DiscoverPods: %v", err)
	}
	if len(pods) != 1 || pods[0].Namespace != "healtest-demo" || pods[0].PodName != "app-local" {
		t.Fatalf("expected only [healtest-demo/app-local], got %+v", pods)
	}
	if pods[0].Cluster != "pi5-k3s" || len(pods[0].Containers) != 1 || pods[0].Containers[0] != "app" {
		t.Fatalf("unexpected discovered pod metadata: %+v", pods[0])
	}

	// Verify periodic streaming emits K8sInventoryFrame and stops cleanly on cancel.
	ch := make(chan protocol.K8sInventoryFrame, 2)
	done := make(chan struct{})
	go func() {
		defer close(done)
		runner.StreamInventory(ctx, "k8s-agent-a", 20*time.Millisecond, ch)
	}()

	select {
	case frame := <-ch:
		if frame.Type != protocol.FrameK8sInventory || frame.AgentID != "k8s-agent-a" || len(frame.K8sInventory) != 1 {
			t.Fatalf("unexpected K8sInventoryFrame: %+v", frame)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for streamed K8sInventoryFrame")
	}

	cancel()
	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("StreamInventory did not exit on context cancel")
	}
}

func TestCgroupV2PauserAndLinuxNetemExecutor_FakeFS(t *testing.T) {
	// 1. Test CgroupV2Pauser against a temp cgroup v2 hierarchy.
	cgRoot := t.TempDir()
	containerID := "abcdef1234567890"
	containerDir := filepath.Join(cgRoot, "kubepods.slice", "kubepods-besteffort.slice", "cri-containerd-"+containerID+".scope")
	if err := os.MkdirAll(containerDir, 0o755); err != nil {
		t.Fatalf("mkdir fake cgroup dir: %v", err)
	}
	freezeFile := filepath.Join(containerDir, "cgroup.freeze")
	if err := os.WriteFile(freezeFile, []byte("0\n"), 0o644); err != nil {
		t.Fatalf("seed cgroup.freeze: %v", err)
	}

	pauser := &CgroupV2Pauser{CgroupRoot: cgRoot}
	target := ContainerTarget{
		Namespace:     "healtest-demo",
		PodName:       "api-1",
		ContainerName: "app",
		ContainerID:   containerID,
	}

	if err := pauser.Pause(context.Background(), target); err != nil {
		t.Fatalf("CgroupV2Pauser.Pause: %v", err)
	}
	raw, _ := os.ReadFile(freezeFile)
	if strings.TrimSpace(string(raw)) != "1" {
		t.Fatalf("expected cgroup.freeze=1 after Pause, got %q", string(raw))
	}
	if err := pauser.Unpause(context.Background(), target); err != nil {
		t.Fatalf("CgroupV2Pauser.Unpause: %v", err)
	}
	raw, _ = os.ReadFile(freezeFile)
	if strings.TrimSpace(string(raw)) != "0" {
		t.Fatalf("expected cgroup.freeze=0 after Unpause, got %q", string(raw))
	}

	// 2. Test LinuxPodNetemExecutor against a fake /proc tree and mock command runner.
	procRoot := t.TempDir()
	pidDir := filepath.Join(procRoot, "42424")
	if err := os.MkdirAll(filepath.Join(pidDir, "ns"), 0o755); err != nil {
		t.Fatalf("mkdir fake proc ns dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "cgroup"), []byte("0::/kubepods.slice/cri-containerd-"+containerID+".scope\n"), 0o644); err != nil {
		t.Fatalf("write fake proc cgroup: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "ns", "net"), []byte{}, 0o644); err != nil {
		t.Fatalf("write fake proc ns/net: %v", err)
	}

	var calls []string
	execRunner := func(_ context.Context, name string, args ...string) ([]byte, error) {
		joined := name + " " + strings.Join(args, " ")
		calls = append(calls, joined)
		if strings.Contains(joined, "ip route show default") {
			return []byte("default via 10.42.0.1 dev eth0\n"), nil
		}
		return nil, nil
	}
	netemExec := NewLinuxPodNetemExecutor(procRoot, execRunner)

	if err := netemExec.Apply(context.Background(), target, PodNetemSpec{LatencyMs: 75, LossPct: 2.5}); err != nil {
		t.Fatalf("LinuxPodNetemExecutor.Apply: %v", err)
	}
	if err := netemExec.Clear(context.Background(), target); err != nil {
		t.Fatalf("LinuxPodNetemExecutor.Clear: %v", err)
	}

	joinedCalls := strings.Join(calls, "\n")
	if !strings.Contains(joinedCalls, "tc qdisc replace dev eth0 root netem delay 75ms loss 2.5%") {
		t.Fatalf("expected nsenter tc netem replace command, got:\n%s", joinedCalls)
	}
	if !strings.Contains(joinedCalls, "tc qdisc del dev eth0 root") {
		t.Fatalf("expected nsenter tc qdisc del command, got:\n%s", joinedCalls)
	}
}
