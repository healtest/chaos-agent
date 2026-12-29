// Package k8s implements the opt-in lightweight Kubernetes fault runner and
// local-node pod discovery for HealTest chaos-agent (AGENT_MODE=kubernetes).
package k8s

import (
	"fmt"
	"os"
	"strings"
	"time"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

const (
	// DefaultInventoryInterval is the default cadence for streaming K8sInventoryFrame updates.
	DefaultInventoryInterval = 10 * time.Second
	// DefaultAPITimeout bounds Kubernetes API requests and cleanup operations.
	DefaultAPITimeout = 10 * time.Second
)

// Hardcoded immutable denylist of cluster control-plane namespaces that
// chaos-agent will NEVER discover or target regardless of configuration.
var protectedNamespaces = map[string]struct{}{
	"kube-system":     {},
	"kube-public":     {},
	"kube-node-lease": {},
}

// Config holds Kubernetes runtime identity and namespace scoping loaded from
// Downward API environment variables and opt-in allowlist configuration.
type Config struct {
	ClusterName       string
	PodNamespace      string
	PodName           string
	NodeName          string
	AllowedNamespaces []string
	KubeconfigPath    string
}

// IsProtectedNamespace reports whether namespace belongs to the hardcoded
// immutable cluster-system denylist (kube-system, kube-public, kube-node-lease).
func IsProtectedNamespace(namespace string) bool {
	_, blocked := protectedNamespaces[strings.ToLower(strings.TrimSpace(namespace))]
	return blocked
}

// LoadConfigFromEnv reads Kubernetes agent configuration from environment
// variables injected by the DaemonSet Downward API or local dev environment.
func LoadConfigFromEnv() Config {
	return Config{
		ClusterName:       strings.TrimSpace(os.Getenv("K8S_CLUSTER_NAME")),
		PodNamespace:      strings.TrimSpace(os.Getenv("POD_NAMESPACE")),
		PodName:           strings.TrimSpace(os.Getenv("POD_NAME")),
		NodeName:          strings.TrimSpace(os.Getenv("NODE_NAME")),
		AllowedNamespaces: parseNamespaceList(os.Getenv("K8S_ALLOWED_NAMESPACES")),
		KubeconfigPath:    strings.TrimSpace(os.Getenv("KUBECONFIG")),
	}
}

// NewClientset initializes a Kubernetes client using rest.InClusterConfig()
// first, falling back to KUBECONFIG / ~/.kube/config for local development.
func NewClientset(kubeconfigPath string) (kubernetes.Interface, error) {
	restCfg, err := buildRESTConfig(kubeconfigPath)
	if err != nil {
		return nil, err
	}
	client, err := kubernetes.NewForConfig(restCfg)
	if err != nil {
		return nil, fmt.Errorf("create kubernetes clientset: %w", err)
	}
	return client, nil
}

func buildRESTConfig(kubeconfigPath string) (*rest.Config, error) {
	if cfg, err := rest.InClusterConfig(); err == nil {
		if cfg.Timeout == 0 {
			cfg.Timeout = DefaultAPITimeout
		}
		return cfg, nil
	}

	loadingRules := clientcmd.NewDefaultClientConfigLoadingRules()
	if trimmed := strings.TrimSpace(kubeconfigPath); trimmed != "" {
		loadingRules.ExplicitPath = trimmed
	}
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
		loadingRules,
		&clientcmd.ConfigOverrides{},
	).ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("kubernetes client config unavailable (tried in-cluster and kubeconfig): %w", err)
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = DefaultAPITimeout
	}
	return cfg, nil
}

func parseNamespaceList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	seen := make(map[string]struct{}, len(parts))
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		clean := strings.ToLower(strings.TrimSpace(p))
		if clean == "" {
			continue
		}
		if _, dup := seen[clean]; dup {
			continue
		}
		seen[clean] = struct{}{}
		out = append(out, clean)
	}
	return out
}
