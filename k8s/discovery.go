package k8s

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sort"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/HealTest/chaos-agent/pkg/protocol"
)

// DiscoverPods lists eligible pods on the local node (or allowed namespaces),
// unconditionally filtering out protected system namespaces and the agent's own pod.
func (r *FaultRunner) DiscoverPods(ctx context.Context) ([]protocol.K8sPodInfo, error) {
	if r == nil || r.client == nil {
		return nil, errors.New("kubernetes client is not initialized")
	}

	listOpts := metav1.ListOptions{}
	if r.cfg.NodeName != "" {
		listOpts.FieldSelector = "spec.nodeName=" + r.cfg.NodeName
	}

	var rawPods []corev1.Pod
	if r.allowlistEnabled {
		// Query per allowed namespace so least-privilege namespace-scoped RBAC Roles work cleanly.
		for _, ns := range r.allowedNamespaceList {
			if IsProtectedNamespace(ns) {
				continue
			}
			podList, err := r.client.CoreV1().Pods(ns).List(ctx, listOpts)
			if err != nil {
				return nil, fmt.Errorf("list pods in namespace %q: %w", ns, err)
			}
			rawPods = append(rawPods, podList.Items...)
		}
	} else {
		podList, err := r.client.CoreV1().Pods(metav1.NamespaceAll).List(ctx, listOpts)
		if err != nil {
			return nil, fmt.Errorf("list cluster pods: %w", err)
		}
		rawPods = append(rawPods, podList.Items...)
	}

	pods := make([]protocol.K8sPodInfo, 0, len(rawPods))
	for i := range rawPods {
		pod := &rawPods[i]
		if IsProtectedNamespace(pod.Namespace) {
			continue
		}
		if r.isSelfPod(pod.Namespace, pod.Name) {
			continue
		}
		// Enforce node affinity client-side as well (covers fake.NewSimpleClientset tests).
		if r.cfg.NodeName != "" && pod.Spec.NodeName != r.cfg.NodeName {
			continue
		}
		pods = append(pods, podToInfo(pod, r.cfg.ClusterName))
	}

	sort.Slice(pods, func(i, j int) bool {
		if pods[i].Namespace != pods[j].Namespace {
			return pods[i].Namespace < pods[j].Namespace
		}
		return pods[i].PodName < pods[j].PodName
	})

	return pods, nil
}

// BuildInventoryFrame captures a point-in-time K8sInventoryFrame ready for WebSocket delivery.
func (r *FaultRunner) BuildInventoryFrame(ctx context.Context, agentID string) (protocol.K8sInventoryFrame, error) {
	pods, err := r.DiscoverPods(ctx)
	if err != nil {
		return protocol.K8sInventoryFrame{}, err
	}
	return protocol.K8sInventoryFrame{
		Type:         protocol.FrameK8sInventory,
		AgentID:      agentID,
		AgentMode:    protocol.AgentModeKubernetes,
		Cluster:      r.cfg.ClusterName,
		NodeName:     r.cfg.NodeName,
		K8sInventory: pods,
		Timestamp:    time.Now().UTC(),
	}, nil
}

// StreamInventory periodically lists local pods and publishes compact K8sInventoryFrame
// snapshots until ctx is canceled.
func (r *FaultRunner) StreamInventory(ctx context.Context, agentID string, interval time.Duration, out chan<- protocol.K8sInventoryFrame) {
	if r == nil || out == nil {
		return
	}
	if interval <= 0 {
		interval = DefaultInventoryInterval
	}
	reqTimeout := DefaultAPITimeout
	if interval < reqTimeout {
		reqTimeout = interval
	}

	emit := func() {
		callCtx, cancel := context.WithTimeout(ctx, reqTimeout)
		frame, err := r.BuildInventoryFrame(callCtx, agentID)
		cancel()
		if err != nil {
			if ctx.Err() == nil {
				log.Printf("[k8s] pod inventory discovery failed: %v", err)
			}
			return
		}
		select {
		case out <- frame:
		default:
			// Drop frame when consumer is backed up or disconnected so discovery never stalls.
		}
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			emit()
		}
	}
}

func podToInfo(pod *corev1.Pod, cluster string) protocol.K8sPodInfo {
	var labelsCopy map[string]string
	if len(pod.Labels) > 0 {
		labelsCopy = make(map[string]string, len(pod.Labels))
		for k, v := range pod.Labels {
			labelsCopy[k] = v
		}
	}
	containers := make([]string, 0, len(pod.Spec.Containers))
	for _, c := range pod.Spec.Containers {
		containers = append(containers, c.Name)
	}
	return protocol.K8sPodInfo{
		Cluster:    cluster,
		Namespace:  pod.Namespace,
		PodName:    pod.Name,
		NodeName:   pod.Spec.NodeName,
		PodIP:      pod.Status.PodIP,
		Phase:      string(pod.Status.Phase),
		Labels:     labelsCopy,
		Containers: containers,
	}
}
