package k8s

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/kubernetes"

	"github.com/HealTest/chaos-agent/pkg/protocol"
)

const (
	defaultCgroupRoot  = "/sys/fs/cgroup"
	defaultProcRoot    = "/proc"
	maxNetemLatencyMs  = 60000
	maxCgroupWalkDepth = 8
)

// CommandRunner executes an OS command with explicit argument slices (no shell).
type CommandRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

// ContainerTarget identifies a pod container on the local Kubernetes node.
type ContainerTarget struct {
	Namespace     string
	PodName       string
	PodUID        string
	ContainerName string
	ContainerID   string
}

func (t ContainerTarget) podKey() string {
	return t.Namespace + "/" + t.PodName
}

func (t ContainerTarget) containerKey() string {
	return t.Namespace + "/" + t.PodName + "/" + t.ContainerName
}

// PodNetemSpec defines bounded tc netem latency and packet loss parameters.
type PodNetemSpec struct {
	LatencyMs int
	LossPct   float64
}

// ContainerPauser freezes and thaws a local container (mockable in unit tests).
type ContainerPauser interface {
	Pause(ctx context.Context, target ContainerTarget) error
	Unpause(ctx context.Context, target ContainerTarget) error
}

// PodNetemExecutor applies and clears tc netem qdiscs inside a pod's netns.
type PodNetemExecutor interface {
	Apply(ctx context.Context, target ContainerTarget, spec PodNetemSpec) error
	Clear(ctx context.Context, target ContainerTarget) error
}

// FaultRunner executes bounded Kubernetes faults (Pod Kill, Container Pause,
// Pod Network Latency/Loss) with immutable safety guards and deterministic rollback.
type FaultRunner struct {
	client               kubernetes.Interface
	cfg                  Config
	allowlistEnabled     bool
	allowedNamespaces    map[string]struct{}
	allowedNamespaceList []string
	pauser               ContainerPauser
	netem                PodNetemExecutor

	mu          sync.Mutex
	paused      map[string]ContainerTarget
	netemActive map[string]ContainerTarget
}

// NewRunner creates a FaultRunner backed by Linux cgroup v2 freeze and nsenter+tc netem.
func NewRunner(client kubernetes.Interface, cfg Config) *FaultRunner {
	return NewRunnerWithExecutors(
		client,
		cfg,
		&CgroupV2Pauser{CgroupRoot: defaultCgroupRoot},
		NewLinuxPodNetemExecutor(defaultProcRoot, nil),
	)
}

// NewRunnerWithExecutors creates a FaultRunner with injectable runtime/netns executors for tests.
func NewRunnerWithExecutors(client kubernetes.Interface, cfg Config, pauser ContainerPauser, netem PodNetemExecutor) *FaultRunner {
	cfg.ClusterName = strings.TrimSpace(cfg.ClusterName)
	cfg.PodNamespace = strings.TrimSpace(cfg.PodNamespace)
	cfg.PodName = strings.TrimSpace(cfg.PodName)
	cfg.NodeName = strings.TrimSpace(cfg.NodeName)

	allowSet := make(map[string]struct{}, len(cfg.AllowedNamespaces))
	allowList := make([]string, 0, len(cfg.AllowedNamespaces))
	for _, raw := range cfg.AllowedNamespaces {
		ns := strings.ToLower(strings.TrimSpace(raw))
		if ns == "" {
			continue
		}
		if _, dup := allowSet[ns]; dup {
			continue
		}
		allowSet[ns] = struct{}{}
		allowList = append(allowList, ns)
	}
	sort.Strings(allowList)

	if pauser == nil {
		pauser = &CgroupV2Pauser{CgroupRoot: defaultCgroupRoot}
	}
	if netem == nil {
		netem = NewLinuxPodNetemExecutor(defaultProcRoot, nil)
	}

	return &FaultRunner{
		client:               client,
		cfg:                  cfg,
		allowlistEnabled:     len(allowList) > 0,
		allowedNamespaces:    allowSet,
		allowedNamespaceList: allowList,
		pauser:               pauser,
		netem:                netem,
		paused:               make(map[string]ContainerTarget),
		netemActive:          make(map[string]ContainerTarget),
	}
}

// Config returns a copy of the FaultRunner's normalized configuration.
func (r *FaultRunner) Config() Config {
	cfg := r.cfg
	if len(r.allowedNamespaceList) > 0 {
		cfg.AllowedNamespaces = make([]string, len(r.allowedNamespaceList))
		copy(cfg.AllowedNamespaces, r.allowedNamespaceList)
	}
	return cfg
}

// ActivePausedCount reports how many containers are currently tracked as frozen.
func (r *FaultRunner) ActivePausedCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.paused)
}

// ActiveNetemCount reports how many pods currently have active netem rules tracked.
func (r *FaultRunner) ActiveNetemCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.netemActive)
}

// ValidateNamespace enforces DNS-label sanitization, the hardcoded protected
// namespace denylist, and the configured K8S_ALLOWED_NAMESPACES allowlist.
func (r *FaultRunner) ValidateNamespace(namespace string) (string, error) {
	ns := strings.ToLower(strings.TrimSpace(namespace))
	if ns == "" {
		return "", errors.New("k8s_namespace is required")
	}
	if err := validateDNSName(ns, "k8s_namespace", 63, false); err != nil {
		return "", err
	}
	if IsProtectedNamespace(ns) {
		return "", fmt.Errorf("namespace %q is unconditionally blocked by the hardcoded protected namespace denylist", ns)
	}
	if r.allowlistEnabled {
		if _, ok := r.allowedNamespaces[ns]; !ok {
			return "", fmt.Errorf("namespace %q is outside the configured K8S_ALLOWED_NAMESPACES allowlist", ns)
		}
	}
	return ns, nil
}

func (r *FaultRunner) isSelfPod(namespace, podName string) bool {
	if r.cfg.PodName == "" || podName != r.cfg.PodName {
		return false
	}
	if r.cfg.PodNamespace == "" {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(namespace), r.cfg.PodNamespace)
}

func (r *FaultRunner) validateTargetPod(pod *corev1.Pod, requireLocalNode bool) error {
	if pod == nil {
		return errors.New("target pod is nil")
	}
	if _, err := r.ValidateNamespace(pod.Namespace); err != nil {
		return err
	}
	if r.isSelfPod(pod.Namespace, pod.Name) {
		return fmt.Errorf("refusing to target chaos-agent's own pod %s/%s", pod.Namespace, pod.Name)
	}
	if requireLocalNode && r.cfg.NodeName != "" && pod.Spec.NodeName != "" && pod.Spec.NodeName != r.cfg.NodeName {
		return fmt.Errorf("pod %s/%s runs on node %q, not local node %q", pod.Namespace, pod.Name, pod.Spec.NodeName, r.cfg.NodeName)
	}
	return nil
}

func (r *FaultRunner) resolvePod(ctx context.Context, namespace, podName, labelSelector string, requireLocalNode bool) (*corev1.Pod, error) {
	if r == nil || r.client == nil {
		return nil, errors.New("kubernetes client is not initialized")
	}
	ns, err := r.ValidateNamespace(namespace)
	if err != nil {
		return nil, err
	}

	cleanPod := strings.TrimSpace(podName)
	cleanSelector := strings.TrimSpace(labelSelector)

	if cleanPod != "" {
		if err := validateDNSName(cleanPod, "k8s_pod_name", 253, true); err != nil {
			return nil, err
		}
		// Reject own pod immediately before issuing any Kubernetes API call.
		if r.isSelfPod(ns, cleanPod) {
			return nil, fmt.Errorf("refusing to target chaos-agent's own pod %s/%s", ns, cleanPod)
		}
		pod, err := r.client.CoreV1().Pods(ns).Get(ctx, cleanPod, metav1.GetOptions{})
		if err != nil {
			return nil, fmt.Errorf("get pod %s/%s: %w", ns, cleanPod, err)
		}
		if err := r.validateTargetPod(pod, requireLocalNode); err != nil {
			return nil, err
		}
		return pod, nil
	}

	if cleanSelector == "" {
		return nil, errors.New("either k8s_pod_name or k8s_label_selector is required")
	}
	parsedSelector, err := labels.Parse(cleanSelector)
	if err != nil {
		return nil, fmt.Errorf("invalid k8s_label_selector %q: %w", cleanSelector, err)
	}

	listOpts := metav1.ListOptions{LabelSelector: cleanSelector}
	if requireLocalNode && r.cfg.NodeName != "" {
		listOpts.FieldSelector = "spec.nodeName=" + r.cfg.NodeName
	}
	podList, err := r.client.CoreV1().Pods(ns).List(ctx, listOpts)
	if err != nil {
		return nil, fmt.Errorf("list pods in %q matching %q: %w", ns, cleanSelector, err)
	}

	candidates := make([]*corev1.Pod, 0, len(podList.Items))
	for i := range podList.Items {
		pod := &podList.Items[i]
		if !parsedSelector.Matches(labels.Set(pod.Labels)) {
			continue
		}
		if err := r.validateTargetPod(pod, requireLocalNode); err != nil {
			continue
		}
		candidates = append(candidates, pod)
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("no eligible pod found in namespace %q matching selector %q", ns, cleanSelector)
	}

	sort.Slice(candidates, func(i, j int) bool {
		// Prefer Running pods and local-node pods deterministically.
		iRun := candidates[i].Status.Phase == corev1.PodRunning
		jRun := candidates[j].Status.Phase == corev1.PodRunning
		if iRun != jRun {
			return iRun
		}
		if r.cfg.NodeName != "" {
			iLocal := candidates[i].Spec.NodeName == r.cfg.NodeName
			jLocal := candidates[j].Spec.NodeName == r.cfg.NodeName
			if iLocal != jLocal {
				return iLocal
			}
		}
		return candidates[i].Name < candidates[j].Name
	})

	return candidates[0], nil
}

// KillPod deletes a single matched pod via the Kubernetes API, allowing its
// owning Deployment/ReplicaSet/StatefulSet to self-heal.
func (r *FaultRunner) KillPod(ctx context.Context, namespace, podName, labelSelector string, gracePeriodSec *int64) (protocol.K8sPodInfo, error) {
	grace := int64(0)
	if gracePeriodSec != nil {
		if *gracePeriodSec < 0 {
			return protocol.K8sPodInfo{}, fmt.Errorf("invalid grace period %d: must be >= 0", *gracePeriodSec)
		}
		grace = *gracePeriodSec
	}

	pod, err := r.resolvePod(ctx, namespace, podName, labelSelector, false)
	if err != nil {
		return protocol.K8sPodInfo{}, err
	}
	if err := r.client.CoreV1().Pods(pod.Namespace).Delete(ctx, pod.Name, metav1.DeleteOptions{
		GracePeriodSeconds: &grace,
	}); err != nil {
		return protocol.K8sPodInfo{}, fmt.Errorf("delete pod %s/%s: %w", pod.Namespace, pod.Name, err)
	}
	return podToInfo(pod, r.cfg.ClusterName), nil
}

// PauseContainer freezes the targeted container on the local node and records
// it for deterministic thawing on UnpauseContainer or CleanupAll.
func (r *FaultRunner) PauseContainer(ctx context.Context, namespace, podName, labelSelector, containerName string) (ContainerTarget, error) {
	pod, err := r.resolvePod(ctx, namespace, podName, labelSelector, true)
	if err != nil {
		return ContainerTarget{}, err
	}
	target, err := resolveContainerTarget(pod, containerName)
	if err != nil {
		return ContainerTarget{}, err
	}
	if err := r.pauser.Pause(ctx, target); err != nil {
		return ContainerTarget{}, fmt.Errorf("pause container %s: %w", target.containerKey(), err)
	}

	r.mu.Lock()
	r.paused[target.containerKey()] = target
	r.mu.Unlock()
	return target, nil
}

// UnpauseContainer thaws one or more frozen containers matching the given target.
// When namespace, podName, and labelSelector are all empty, every tracked paused
// container is thawed.
func (r *FaultRunner) UnpauseContainer(ctx context.Context, namespace, podName, labelSelector, containerName string) (int, error) {
	cleanNS := strings.TrimSpace(namespace)
	cleanPod := strings.TrimSpace(podName)
	cleanSel := strings.TrimSpace(labelSelector)
	cleanContainer := strings.TrimSpace(containerName)

	if cleanNS == "" && cleanPod == "" && cleanSel == "" {
		return r.unpauseAll(ctx)
	}

	ns, err := r.ValidateNamespace(cleanNS)
	if err != nil {
		return 0, err
	}
	if cleanContainer != "" {
		if err := validateDNSName(cleanContainer, "k8s_container_name", 63, false); err != nil {
			return 0, err
		}
	}

	// Fast path: match against tracked paused containers first (works even if pod was deleted/recreated).
	if cleanPod != "" {
		if err := validateDNSName(cleanPod, "k8s_pod_name", 253, true); err != nil {
			return 0, err
		}
		if r.isSelfPod(ns, cleanPod) {
			return 0, fmt.Errorf("refusing to target chaos-agent's own pod %s/%s", ns, cleanPod)
		}
		if targets := r.matchingPausedTargets(ns, cleanPod, cleanContainer); len(targets) > 0 {
			return r.unpauseTargets(ctx, targets)
		}
	}

	// Fallback: resolve via Kubernetes API for label selectors or post-restart manual recovery.
	pod, err := r.resolvePod(ctx, ns, cleanPod, cleanSel, true)
	if err != nil {
		return 0, err
	}
	if targets := r.matchingPausedTargets(pod.Namespace, pod.Name, cleanContainer); len(targets) > 0 {
		return r.unpauseTargets(ctx, targets)
	}
	target, err := resolveContainerTarget(pod, cleanContainer)
	if err != nil {
		return 0, err
	}
	if err := r.pauser.Unpause(ctx, target); err != nil {
		return 0, fmt.Errorf("unpause container %s: %w", target.containerKey(), err)
	}
	return 1, nil
}

// ValidatePodNetemSpec checks that latency and packet loss values are within safe bounds.
func ValidatePodNetemSpec(spec PodNetemSpec) error {
	if spec.LatencyMs < 0 || spec.LatencyMs > maxNetemLatencyMs {
		return fmt.Errorf("invalid latency_ms %d: must be in [0, %d]", spec.LatencyMs, maxNetemLatencyMs)
	}
	if math.IsNaN(spec.LossPct) || math.IsInf(spec.LossPct, 0) || spec.LossPct < 0 || spec.LossPct > 100 {
		return fmt.Errorf("invalid loss_pct %v: must be in [0, 100]", spec.LossPct)
	}
	if spec.LatencyMs == 0 && spec.LossPct == 0 {
		return errors.New("at least one of latency_ms or loss_pct must be > 0")
	}
	return nil
}

// ApplyPodNetem applies tc netem delay and/or packet loss inside the targeted
// pod's network namespace on the local node (refusing hostNetwork pods to
// preserve C2 host connectivity).
func (r *FaultRunner) ApplyPodNetem(ctx context.Context, namespace, podName, labelSelector string, spec PodNetemSpec) (ContainerTarget, error) {
	if err := ValidatePodNetemSpec(spec); err != nil {
		return ContainerTarget{}, err
	}
	pod, err := r.resolvePod(ctx, namespace, podName, labelSelector, true)
	if err != nil {
		return ContainerTarget{}, err
	}
	if pod.Spec.HostNetwork {
		return ContainerTarget{}, fmt.Errorf("refusing to apply pod netem to hostNetwork pod %s/%s (preserves C2 host connectivity)", pod.Namespace, pod.Name)
	}
	target, err := resolveContainerTarget(pod, "")
	if err != nil {
		return ContainerTarget{}, err
	}
	if err := r.netem.Apply(ctx, target, spec); err != nil {
		return ContainerTarget{}, fmt.Errorf("apply pod netem on %s: %w", target.podKey(), err)
	}

	r.mu.Lock()
	r.netemActive[target.podKey()] = target
	r.mu.Unlock()
	return target, nil
}

// ClearPodNetem removes injected tc netem qdiscs from the targeted pod's network
// namespace. When namespace, podName, and labelSelector are all empty, every
// tracked pod netem fault is cleared.
func (r *FaultRunner) ClearPodNetem(ctx context.Context, namespace, podName, labelSelector string) (int, error) {
	cleanNS := strings.TrimSpace(namespace)
	cleanPod := strings.TrimSpace(podName)
	cleanSel := strings.TrimSpace(labelSelector)

	if cleanNS == "" && cleanPod == "" && cleanSel == "" {
		return r.clearAllNetem(ctx)
	}

	ns, err := r.ValidateNamespace(cleanNS)
	if err != nil {
		return 0, err
	}

	if cleanPod != "" {
		if err := validateDNSName(cleanPod, "k8s_pod_name", 253, true); err != nil {
			return 0, err
		}
		if r.isSelfPod(ns, cleanPod) {
			return 0, fmt.Errorf("refusing to target chaos-agent's own pod %s/%s", ns, cleanPod)
		}
		key := ns + "/" + cleanPod
		r.mu.Lock()
		tracked, ok := r.netemActive[key]
		r.mu.Unlock()
		if ok {
			return r.clearNetemTargets(ctx, []ContainerTarget{tracked})
		}
	}

	pod, err := r.resolvePod(ctx, ns, cleanPod, cleanSel, true)
	if err != nil {
		return 0, err
	}
	if pod.Spec.HostNetwork {
		return 0, fmt.Errorf("refusing to modify hostNetwork pod %s/%s", pod.Namespace, pod.Name)
	}
	key := pod.Namespace + "/" + pod.Name
	r.mu.Lock()
	tracked, ok := r.netemActive[key]
	r.mu.Unlock()
	if ok {
		return r.clearNetemTargets(ctx, []ContainerTarget{tracked})
	}
	target, err := resolveContainerTarget(pod, "")
	if err != nil {
		return 0, err
	}
	if err := r.netem.Clear(ctx, target); err != nil {
		return 0, fmt.Errorf("clear pod netem on %s: %w", target.podKey(), err)
	}
	return 1, nil
}

// CleanupAll unpauses all frozen containers and deletes all injected pod tc netem
// qdiscs. Designed to register directly as a SafetyFuseManager cleanup hook.
func (r *FaultRunner) CleanupAll() error {
	if r == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), DefaultAPITimeout)
	defer cancel()

	var errs []error
	if _, err := r.unpauseAll(ctx); err != nil {
		errs = append(errs, err)
	}
	if _, err := r.clearAllNetem(ctx); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (r *FaultRunner) matchingPausedTargets(namespace, podName, containerName string) []ContainerTarget {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []ContainerTarget
	for _, t := range r.paused {
		if t.Namespace != namespace || t.PodName != podName {
			continue
		}
		if containerName != "" && t.ContainerName != containerName {
			continue
		}
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].containerKey() < out[j].containerKey() })
	return out
}

func (r *FaultRunner) unpauseAll(ctx context.Context) (int, error) {
	r.mu.Lock()
	targets := make([]ContainerTarget, 0, len(r.paused))
	for _, t := range r.paused {
		targets = append(targets, t)
	}
	r.mu.Unlock()
	sort.Slice(targets, func(i, j int) bool { return targets[i].containerKey() < targets[j].containerKey() })
	return r.unpauseTargets(ctx, targets)
}

func (r *FaultRunner) unpauseTargets(ctx context.Context, targets []ContainerTarget) (int, error) {
	var errs []error
	cleared := 0
	for _, t := range targets {
		if err := r.pauser.Unpause(ctx, t); err != nil {
			errs = append(errs, fmt.Errorf("unpause %s: %w", t.containerKey(), err))
			continue
		}
		r.mu.Lock()
		delete(r.paused, t.containerKey())
		r.mu.Unlock()
		cleared++
	}
	return cleared, errors.Join(errs...)
}

func (r *FaultRunner) clearAllNetem(ctx context.Context) (int, error) {
	r.mu.Lock()
	targets := make([]ContainerTarget, 0, len(r.netemActive))
	for _, t := range r.netemActive {
		targets = append(targets, t)
	}
	r.mu.Unlock()
	sort.Slice(targets, func(i, j int) bool { return targets[i].podKey() < targets[j].podKey() })
	return r.clearNetemTargets(ctx, targets)
}

func (r *FaultRunner) clearNetemTargets(ctx context.Context, targets []ContainerTarget) (int, error) {
	var errs []error
	cleared := 0
	for _, t := range targets {
		if err := r.netem.Clear(ctx, t); err != nil {
			errs = append(errs, fmt.Errorf("clear netem %s: %w", t.podKey(), err))
			continue
		}
		r.mu.Lock()
		delete(r.netemActive, t.podKey())
		r.mu.Unlock()
		cleared++
	}
	return cleared, errors.Join(errs...)
}

func resolveContainerTarget(pod *corev1.Pod, requestedName string) (ContainerTarget, error) {
	name := strings.TrimSpace(requestedName)
	if name != "" {
		if err := validateDNSName(name, "k8s_container_name", 63, false); err != nil {
			return ContainerTarget{}, err
		}
		found := false
		for _, c := range pod.Spec.Containers {
			if c.Name == name {
				found = true
				break
			}
		}
		if !found {
			for _, cs := range pod.Status.ContainerStatuses {
				if cs.Name == name {
					found = true
					break
				}
			}
		}
		if !found {
			return ContainerTarget{}, fmt.Errorf("container %q not found in pod %s/%s", name, pod.Namespace, pod.Name)
		}
	} else {
		switch {
		case len(pod.Spec.Containers) > 0:
			name = pod.Spec.Containers[0].Name
		case len(pod.Status.ContainerStatuses) > 0:
			name = pod.Status.ContainerStatuses[0].Name
		default:
			return ContainerTarget{}, fmt.Errorf("pod %s/%s has no containers", pod.Namespace, pod.Name)
		}
	}

	var containerID string
	for _, cs := range pod.Status.ContainerStatuses {
		if cs.Name == name && cs.ContainerID != "" {
			containerID = stripContainerRuntimePrefix(cs.ContainerID)
			break
		}
	}
	// When no containerName was requested (e.g. pod-level netem), fall back to any container with an ID.
	if containerID == "" && strings.TrimSpace(requestedName) == "" {
		for _, cs := range pod.Status.ContainerStatuses {
			if cs.ContainerID != "" {
				containerID = stripContainerRuntimePrefix(cs.ContainerID)
				break
			}
		}
	}

	return ContainerTarget{
		Namespace:     pod.Namespace,
		PodName:       pod.Name,
		PodUID:        string(pod.UID),
		ContainerName: name,
		ContainerID:   containerID,
	}, nil
}

func stripContainerRuntimePrefix(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if idx := strings.Index(trimmed, "://"); idx >= 0 {
		return trimmed[idx+3:]
	}
	return trimmed
}

func sanitizeContainerID(raw string) (string, error) {
	id := stripContainerRuntimePrefix(raw)
	if id == "" {
		return "", errors.New("container ID is unavailable (pod may not be running on this node)")
	}
	if len(id) > 128 {
		return "", fmt.Errorf("invalid container ID length %d", len(id))
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		valid := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
		if !valid {
			return "", fmt.Errorf("invalid container ID %q", raw)
		}
	}
	return id, nil
}

func validateDNSName(value, field string, maxLen int, allowDots bool) error {
	if value == "" || len(value) > maxLen {
		return fmt.Errorf("invalid %s %q: length must be 1..%d", field, value, maxLen)
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		isAllowedPunct := c == '-' || (allowDots && c == '.')
		if !isAlphaNum && !isAllowedPunct {
			return fmt.Errorf("invalid %s %q: disallowed character %q", field, value, c)
		}
		if (i == 0 || i == len(value)-1) && !isAlphaNum {
			return fmt.Errorf("invalid %s %q: must start and end with alphanumeric", field, value)
		}
	}
	if allowDots && strings.Contains(value, "..") {
		return fmt.Errorf("invalid %s %q: consecutive dots not allowed", field, value)
	}
	return nil
}

// CgroupV2Pauser freezes and thaws containers in pure Go via cgroup v2 cgroup.freeze.
type CgroupV2Pauser struct {
	CgroupRoot string

	mu    sync.Mutex
	paths map[string]string
}

// Pause locates the container's cgroup.freeze file and writes "1\n".
func (p *CgroupV2Pauser) Pause(_ context.Context, target ContainerTarget) error {
	freezePath, err := p.resolveFreezePath(target)
	if err != nil {
		return err
	}
	if err := os.WriteFile(freezePath, []byte("1\n"), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", freezePath, err)
	}
	p.mu.Lock()
	if p.paths == nil {
		p.paths = make(map[string]string)
	}
	p.paths[target.containerKey()] = freezePath
	p.mu.Unlock()
	return nil
}

// Unpause writes "0\n" to the container's cgroup.freeze file (succeeding if the
// container's cgroup no longer exists).
func (p *CgroupV2Pauser) Unpause(_ context.Context, target ContainerTarget) error {
	p.mu.Lock()
	freezePath := p.paths[target.containerKey()]
	p.mu.Unlock()

	if freezePath == "" {
		var err error
		freezePath, err = p.resolveFreezePath(target)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
	}

	if err := os.WriteFile(freezePath, []byte("0\n"), 0o644); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("write %s: %w", freezePath, err)
	}

	p.mu.Lock()
	delete(p.paths, target.containerKey())
	p.mu.Unlock()
	return nil
}

func (p *CgroupV2Pauser) resolveFreezePath(target ContainerTarget) (string, error) {
	cid, err := sanitizeContainerID(target.ContainerID)
	if err != nil {
		return "", err
	}
	root := p.CgroupRoot
	if root == "" {
		root = defaultCgroupRoot
	}
	root = filepath.Clean(root)
	baseDepth := strings.Count(root, string(filepath.Separator))

	var found string
	walkErr := filepath.WalkDir(root, func(curr string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if !d.IsDir() {
			return nil
		}
		if strings.Count(curr, string(filepath.Separator))-baseDepth > maxCgroupWalkDepth {
			return filepath.SkipDir
		}
		if strings.Contains(d.Name(), cid) {
			candidate := filepath.Join(curr, "cgroup.freeze")
			if info, statErr := os.Stat(candidate); statErr == nil && !info.IsDir() {
				found = candidate
				return filepath.SkipAll
			}
		}
		return nil
	})
	if walkErr != nil && !errors.Is(walkErr, filepath.SkipAll) {
		return "", walkErr
	}
	if found == "" {
		return "", fmt.Errorf("cgroup.freeze not found for container %s under %s: %w", cid, root, os.ErrNotExist)
	}
	return found, nil
}

// LinuxPodNetemExecutor resolves a pod's network namespace via procfs and applies
// or removes tc netem rules using nsenter + tc without shell interpolation.
type LinuxPodNetemExecutor struct {
	ProcRoot string
	Runner   CommandRunner

	mu     sync.Mutex
	ifaces map[string]string
}

// NewLinuxPodNetemExecutor constructs a LinuxPodNetemExecutor with optional custom proc root and runner.
func NewLinuxPodNetemExecutor(procRoot string, runner CommandRunner) *LinuxPodNetemExecutor {
	if procRoot == "" {
		procRoot = defaultProcRoot
	}
	if runner == nil {
		runner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
			// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
			return exec.CommandContext(ctx, name, args...).CombinedOutput()
		}
	}
	return &LinuxPodNetemExecutor{
		ProcRoot: procRoot,
		Runner:   runner,
		ifaces:   make(map[string]string),
	}
}

// Apply injects tc netem latency and/or packet loss inside the pod's network namespace.
func (e *LinuxPodNetemExecutor) Apply(ctx context.Context, target ContainerTarget, spec PodNetemSpec) error {
	if err := ValidatePodNetemSpec(spec); err != nil {
		return err
	}
	netnsPath, err := e.findPodNetNS(target)
	if err != nil {
		return err
	}
	iface := e.detectPodInterface(ctx, netnsPath)

	args := []string{"--net=" + netnsPath, "--", "tc", "qdisc", "replace", "dev", iface, "root", "netem"}
	if spec.LatencyMs > 0 {
		args = append(args, "delay", fmt.Sprintf("%dms", spec.LatencyMs))
	}
	if spec.LossPct > 0 {
		args = append(args, "loss", strconv.FormatFloat(spec.LossPct, 'f', -1, 64)+"%")
	}

	if out, err := e.Runner(ctx, "nsenter", args...); err != nil {
		return fmt.Errorf("nsenter tc netem replace on %s (%s): %w (%s)", target.podKey(), iface, err, strings.TrimSpace(string(out)))
	}

	e.mu.Lock()
	e.ifaces[target.podKey()] = iface
	e.mu.Unlock()
	return nil
}

// Clear removes the root tc qdisc inside the pod's network namespace.
func (e *LinuxPodNetemExecutor) Clear(ctx context.Context, target ContainerTarget) error {
	e.mu.Lock()
	iface := e.ifaces[target.podKey()]
	e.mu.Unlock()

	netnsPath, err := e.findPodNetNS(target)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			e.mu.Lock()
			delete(e.ifaces, target.podKey())
			e.mu.Unlock()
			return nil
		}
		return err
	}
	if iface == "" {
		iface = e.detectPodInterface(ctx, netnsPath)
	}

	out, err := e.Runner(ctx, "nsenter", "--net="+netnsPath, "--", "tc", "qdisc", "del", "dev", iface, "root")
	if err != nil {
		msg := strings.ToLower(string(out))
		if !strings.Contains(msg, "no such file") && !strings.Contains(msg, "cannot delete qdisc") {
			return fmt.Errorf("nsenter tc qdisc del on %s (%s): %w (%s)", target.podKey(), iface, err, strings.TrimSpace(string(out)))
		}
	}

	e.mu.Lock()
	delete(e.ifaces, target.podKey())
	e.mu.Unlock()
	return nil
}

func (e *LinuxPodNetemExecutor) findPodNetNS(target ContainerTarget) (string, error) {
	cid, err := sanitizeContainerID(target.ContainerID)
	if err != nil {
		return "", err
	}
	root := e.ProcRoot
	if root == "" {
		root = defaultProcRoot
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", root, err)
	}

	selfPID := os.Getpid()
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, convErr := strconv.Atoi(entry.Name())
		if convErr != nil || pid <= 1 || pid == selfPID {
			continue
		}
		cgData, readErr := os.ReadFile(filepath.Join(root, entry.Name(), "cgroup"))
		if readErr != nil {
			continue
		}
		if !strings.Contains(string(cgData), cid) {
			continue
		}
		netnsPath := filepath.Join(root, entry.Name(), "ns", "net")
		if _, statErr := os.Stat(netnsPath); statErr == nil {
			return netnsPath, nil
		}
	}
	return "", fmt.Errorf("network namespace for container %s not found under %s: %w", cid, root, os.ErrNotExist)
}

func (e *LinuxPodNetemExecutor) detectPodInterface(ctx context.Context, netnsPath string) string {
	out, err := e.Runner(ctx, "nsenter", "--net="+netnsPath, "--", "ip", "route", "show", "default")
	if err == nil {
		fields := strings.Fields(string(out))
		for i := 0; i < len(fields)-1; i++ {
			if fields[i] == "dev" && isSafeIfaceName(fields[i+1]) {
				return fields[i+1]
			}
		}
	}
	return "eth0"
}

func isSafeIfaceName(name string) bool {
	if name == "" || len(name) > 15 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		valid := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
		if !valid {
			return false
		}
	}
	return true
}
