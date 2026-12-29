// Package protocol defines the canonical WebSocket/JSON wire contract shared
// between HealTest chaos-agent and the HealTest C2 control plane.
package protocol

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// CurrentProtocolVersion is the wire protocol version advertised in AgentHello.
const CurrentProtocolVersion = "1.0"

// Canonical WebSocket frame type discriminators.
const (
	FrameRegistration    = "registration"
	FrameMeshUpdate      = "mesh_update"
	FrameMeshTelemetry   = "mesh_telemetry"
	FrameRollbackAck     = "rollback_ack"
	FrameAssertionResult = "assertion_result"
	FrameK8sInventory    = "k8s_inventory"
)

// Canonical agent operating modes advertised in AgentHello and K8sInventoryFrame.
const (
	AgentModeHost       = "host"
	AgentModeKubernetes = "kubernetes"
)

// Canonical FaultCommand actions for steady-state assertion lifecycle.
const (
	ActionSetAssertions   = "set_assertions"
	ActionClearAssertions = "clear_assertions"
)

// Canonical FaultCommand actions for host CPU, memory, disk, and process chaos primitives.
const (
	ActionStressCPU         = "stress_cpu"
	ActionClearStressCPU    = "clear_stress_cpu"
	ActionStressMemory      = "stress_memory"
	ActionClearStressMemory = "clear_stress_memory"
	ActionStressDiskIO      = "stress_disk_io"
	ActionClearDiskIO       = "clear_disk_io"
	ActionFillDisk          = "fill_disk"
	ActionClearDiskFill     = "clear_disk_fill"
	ActionKillProcess       = "kill_process"
)

// Canonical FaultCommand actions for L7 dependency chaos primitives.
const (
	ActionInjectTCPFault = "inject_tcp_fault"
	ActionClearTCPFault  = "clear_tcp_fault"
)

// Canonical FaultCommand actions for optional Kubernetes chaos primitives.
const (
	ActionK8sPodKill          = "k8s_pod_kill"
	ActionK8sContainerPause   = "k8s_container_pause"
	ActionK8sContainerUnpause = "k8s_container_unpause"
	ActionK8sPodNetem         = "k8s_pod_netem"
	ActionK8sClearPodNetem    = "k8s_clear_pod_netem"
)

// AgentHello is sent over WebSocket when the agent first connects to the C2 server.
type AgentHello struct {
	Type            string       `json:"type"`
	ProtocolVersion string       `json:"protocol_version,omitempty"`
	AgentID         string       `json:"agent_id"`
	AgentName       string       `json:"agent_name"`
	Targets         []string     `json:"targets"`
	IP              string       `json:"ip,omitempty"`
	Port            int          `json:"port,omitempty"`
	Region          string       `json:"region,omitempty"`
	Capabilities    []string     `json:"capabilities,omitempty"`
	AgentMode       string       `json:"agent_mode,omitempty"`
	K8sInventory    []K8sPodInfo `json:"k8s_inventory,omitempty"`
}

// RegistrationMessage is a transition alias for AgentHello.
type RegistrationMessage = AgentHello

// FaultCommand represents an incoming fault-injection or recovery instruction from the C2 server.
type FaultCommand struct {
	CommandID        string          `json:"command_id,omitempty"`
	Target           string          `json:"target"`
	Action           string          `json:"action"`
	TargetIP         string          `json:"target_ip,omitempty"`
	ASN              int             `json:"asn,omitempty"`
	Count            int             `json:"count,omitempty"`
	Interval         int             `json:"interval,omitempty"`
	RateKbps         int             `json:"rate_kbps,omitempty"`         // For bandwidth throttling
	DuplicatePct     int             `json:"duplicate_pct,omitempty"`     // For packet duplication
	DNSMode          string          `json:"dns_mode,omitempty"`          // "drop", "timeout", "delay", "nxdomain"
	DNSDelayMs       int             `json:"dns_delay_ms,omitempty"`      // Delay in ms
	DNSTargetDomain  string          `json:"dns_target_domain,omitempty"` // Optional domain scope for DNS NXDOMAIN
	TargetPort       int             `json:"target_port,omitempty"`       // 1..65535 for port-scoped TCP faults
	TCPMode          string          `json:"tcp_mode,omitempty"`          // "drop" | "reset"
	ProbeType        string          `json:"probe_type,omitempty"`
	ProbePort        int             `json:"probe_port,omitempty"`
	DurationSec      int             `json:"duration_sec,omitempty"`
	ExecutionID      string          `json:"execution_id,omitempty"`
	Assertions       []AssertionSpec `json:"assertions,omitempty"`
	CPUWorkers       int             `json:"cpu_workers,omitempty"`
	CPULoadPct       int             `json:"cpu_load_pct,omitempty"`
	MemoryMB         int             `json:"memory_mb,omitempty"`
	MemoryPct        int             `json:"memory_pct,omitempty"`
	DiskFillMB       int             `json:"disk_fill_mb,omitempty"`
	DiskIOBlockKB    int             `json:"disk_io_block_kb,omitempty"`
	DiskIOWorkers    int             `json:"disk_io_workers,omitempty"`
	ProcessName      string          `json:"process_name,omitempty"`
	Signal           string          `json:"signal,omitempty"` // "SIGTERM" (default) | "SIGKILL"
	K8sNamespace     string          `json:"k8s_namespace,omitempty"`
	K8sPodName       string          `json:"k8s_pod_name,omitempty"`
	K8sLabelSelector string          `json:"k8s_label_selector,omitempty"`
	K8sContainerName string          `json:"k8s_container_name,omitempty"`
	LatencyMs        int             `json:"latency_ms,omitempty"`
	LossPct          float64         `json:"loss_pct,omitempty"`
}

// ChaosCommand is a transition alias for FaultCommand.
type ChaosCommand = FaultCommand

// TelemetryFrame represents periodic probe telemetry dispatched from the agent to the C2 server.
// Field tags preserve exact backward compatibility with existing C2 telemetry ingestion.
type TelemetryFrame struct {
	AgentID       string  `json:"AgentID"`
	TargetIP      string  `json:"TargetIP"`
	Status        string  `json:"Status"`
	Latency       string  `json:"Latency"`
	ActivePeers   int     `json:"ActivePeers"`
	ActiveNextHop string  `json:"ActiveNextHop,omitempty"`
	ActivePath    string  `json:"ActivePath,omitempty"`
	ConvergenceMs int     `json:"convergence_ms,omitempty"`
	FlapCount     int     `json:"flap_count,omitempty"`
	ProbeType     string  `json:"probe_type,omitempty"`
	ProbePort     int     `json:"probe_port,omitempty"`
	HTTPStatus    int     `json:"http_status,omitempty"`
	DNSMs         float64 `json:"dns_ms,omitempty"`
	TCPMs         float64 `json:"tcp_ms,omitempty"`
	TLSMs         float64 `json:"tls_ms,omitempty"`
	PathHopsJSON  string  `json:"path_hops_json,omitempty"`
}

// ProbeResult captures multi-protocol synthetic probe timings and status.
type ProbeResult struct {
	ProbeType  string   `json:"probe_type"`
	ProbePort  int      `json:"probe_port,omitempty"`
	Status     string   `json:"status"` // UP | DEGRADED | DROP
	LatencyMs  float64  `json:"latency_ms"`
	LatencyStr string   `json:"latency_str"`
	HTTPStatus int      `json:"http_status,omitempty"`
	DNSMs      float64  `json:"dns_ms,omitempty"`
	TCPMs      float64  `json:"tcp_ms,omitempty"`
	TLSMs      float64  `json:"tls_ms,omitempty"`
	DNSAnswers []string `json:"dns_answers,omitempty"`
	Error      string   `json:"error,omitempty"`
}

// AssertionSpec defines a steady-state hypothesis threshold evaluated by the agent.
type AssertionSpec struct {
	ID                 string  `json:"id"`
	Name               string  `json:"name,omitempty"`
	ProbeType          string  `json:"probe_type"` // icmp | tcp | http | dns
	Target             string  `json:"target"`     // IP, host, or URL
	ProbePort          int     `json:"probe_port,omitempty"`
	ExpectedHTTPStatus int     `json:"expected_http_status,omitempty"`
	MaxLatencyMs       float64 `json:"max_latency_ms,omitempty"`
	ExpectedDNSAnswer  string  `json:"expected_dns_answer,omitempty"` // IP, CIDR prefix, or "non_empty"
	Critical           bool    `json:"critical,omitempty"`
}

// AssertionResult reports the pass/degraded/fail verdict for a single AssertionSpec.
type AssertionResult struct {
	AssertionID        string    `json:"assertion_id"`
	Name               string    `json:"name,omitempty"`
	Passed             bool      `json:"passed"`
	Status             string    `json:"status"` // PASS | DEGRADED | FAIL
	ObservedLatencyMs  float64   `json:"observed_latency_ms,omitempty"`
	ObservedHTTPStatus int       `json:"observed_http_status,omitempty"`
	ObservedDNSAnswers []string  `json:"observed_dns_answers,omitempty"`
	FailureReason      string    `json:"failure_reason,omitempty"`
	EvaluatedAt        time.Time `json:"evaluated_at"`
}

// AssertionFrame streams evaluated steady-state assertions from the agent to C2.
type AssertionFrame struct {
	Type        string            `json:"type"` // FrameAssertionResult ("assertion_result")
	AgentID     string            `json:"agent_id"`
	ExecutionID string            `json:"execution_id,omitempty"`
	Results     []AssertionResult `json:"results"`
	Timestamp   time.Time         `json:"timestamp"`
}

// PathHop represents one network hop returned by traceroute/MTR.
type PathHop struct {
	HopIndex int     `json:"hop_index"`
	IP       string  `json:"ip"`
	RTTMs    float64 `json:"rtt_ms"`
	LossPct  float64 `json:"loss_pct"`
}

// RollbackAck reports the outcome of an operator-triggered or autonomous fault rollback.
type RollbackAck struct {
	Type           string    `json:"type"` // FrameRollbackAck ("rollback_ack")
	AgentID        string    `json:"agent_id"`
	CommandID      string    `json:"command_id,omitempty"`
	Reason         string    `json:"reason"`
	ClearedActions []string  `json:"cleared_actions,omitempty"`
	Success        bool      `json:"success"`
	Error          string    `json:"error,omitempty"`
	Timestamp      time.Time `json:"timestamp"`
}

// MeshPeer represents a discovered remote agent in the mesh.
type MeshPeer struct {
	AgentID string `json:"agent_id"`
	IP      string `json:"ip"`
	Port    int    `json:"port,omitempty"`
	Region  string `json:"region,omitempty"`
}

// MeshUpdateMessage carries the active peer directory pushed from the C2 server.
type MeshUpdateMessage struct {
	Type  string     `json:"type"` // FrameMeshUpdate ("mesh_update")
	Peers []MeshPeer `json:"peers"`
}

// MeshProbeResult holds the pairwise metric from the source agent to a target agent.
type MeshProbeResult struct {
	TargetAgent   string  `json:"target_agent"`
	LatencyMs     float64 `json:"latency_ms"`
	PacketLossPct float64 `json:"packet_loss_pct"`
	JitterMs      float64 `json:"jitter_ms,omitempty"`
}

// MeshTelemetryMessage is the telemetry message sent to C2 containing all pairwise probes.
type MeshTelemetryMessage struct {
	Type        string            `json:"type"` // FrameMeshTelemetry ("mesh_telemetry")
	SourceAgent string            `json:"source_agent"`
	Timestamp   time.Time         `json:"timestamp"`
	MeshProbes  []MeshProbeResult `json:"mesh_probes"`
}

// K8sPodInfo summarizes a discoverable Kubernetes pod for C2 inventory and fault targeting.
type K8sPodInfo struct {
	Cluster    string            `json:"cluster,omitempty"`
	Namespace  string            `json:"namespace"`
	PodName    string            `json:"pod_name"`
	NodeName   string            `json:"node_name,omitempty"`
	PodIP      string            `json:"pod_ip,omitempty"`
	Phase      string            `json:"phase,omitempty"`
	Labels     map[string]string `json:"labels,omitempty"`
	Containers []string          `json:"containers,omitempty"`
}

// K8sInventoryFrame streams periodic Kubernetes pod inventory snapshots from the agent to C2.
type K8sInventoryFrame struct {
	Type         string       `json:"type"` // FrameK8sInventory ("k8s_inventory")
	AgentID      string       `json:"agent_id"`
	AgentMode    string       `json:"agent_mode,omitempty"`
	Cluster      string       `json:"cluster,omitempty"`
	NodeName     string       `json:"node_name,omitempty"`
	K8sInventory []K8sPodInfo `json:"k8s_inventory"`
	Timestamp    time.Time    `json:"timestamp"`
}

// ValidateProtocolVersion accepts empty strings (legacy v0 agents) and compatible
// major-version 1.x protocol versions, rejecting malformed or incompatible versions.
func ValidateProtocolVersion(version string) error {
	if version == "" {
		return nil
	}
	parts := strings.Split(version, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return fmt.Errorf("invalid protocol version %q: expected major.minor", version)
	}
	for _, part := range parts {
		if part == "" {
			return fmt.Errorf("invalid protocol version %q: empty version segment", version)
		}
		for i := 0; i < len(part); i++ {
			if part[i] < '0' || part[i] > '9' {
				return fmt.Errorf("invalid protocol version %q: non-numeric segment %q", version, part)
			}
		}
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil {
		return fmt.Errorf("invalid protocol version %q: %w", version, err)
	}
	if major != 1 {
		return fmt.Errorf("unsupported protocol version %q: expected major version 1 (current %s)", version, CurrentProtocolVersion)
	}
	return nil
}
