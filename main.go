// Package main implements the HealTest Chaos Agent for network fault injection and telemetry probing.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gorilla/websocket"
	"gopkg.in/yaml.v3"

	"github.com/HealTest/chaos-agent/host"
	"github.com/HealTest/chaos-agent/k8s"
	"github.com/HealTest/chaos-agent/mesh"
	"github.com/HealTest/chaos-agent/network"
	"github.com/HealTest/chaos-agent/pkg/protocol"
	"github.com/HealTest/chaos-agent/safety"
)

// AgentConfig holds runtime configuration loaded from config.yaml and environment variables.
type AgentConfig struct {
	AgentName            string   `yaml:"agent_name" json:"agent_name"`
	Targets              []string `yaml:"targets" json:"targets"`
	BGPASN               int      `yaml:"bgp_asn" json:"bgp_asn"`
	BGPPeer              string   `yaml:"bgp_peer" json:"bgp_peer"`
	IP                   string   `yaml:"ip" json:"ip"`
	Port                 int      `yaml:"port" json:"port"`
	Region               string   `yaml:"region" json:"region"`
	ProbeType            string   `yaml:"probe_type" json:"probe_type"`
	ProbePort            int      `yaml:"probe_port" json:"probe_port"`
	AnonymizeLocalIP     bool     `yaml:"anonymize_local_ip" json:"anonymize_local_ip"`
	AllowedKillProcesses []string `yaml:"allowed_kill_processes" json:"allowed_kill_processes"`
}

const (
	agentUserAgent = "HealTest-Agent/1.0"
	defaultC2URL   = "wss://127.0.0.1:8080/ws/agent"

	backoffBase    = 1 * time.Second
	backoffCap     = 30 * time.Second
	backoffJitter  = 0.20
	wsWriteTimeout = 2 * time.Second
)

var (
	errNotConnected = errors.New("not connected to C2 server")

	currentTarget          = "8.8.8.8"
	configuredTargets      = []string{"8.8.8.8"}
	currentProbeType       = "icmp"
	currentProbePort       = 0
	c2ControlHost          = ""
	c2ControlPort          = 0
	targetMutex            sync.RWMutex
	bgpASN                 = 65001
	bgpPeer                = "10.10.10.12"
	bgpPeerDropped         = false
	totalFlapCount         = 0
	lastConvergenceMs      = 0
	lastRecordedNextHop    = ""
	lastPathHopsJSON       = ""
	bgpMutex               sync.RWMutex
	assertionMutex         sync.RWMutex
	activeExecutionID      = ""
	activeAssertions       []protocol.AssertionSpec
	stressMgr              = host.NewStressManager()
	hostMgrMu              sync.RWMutex
	diskMgr                *host.DiskManager
	allowedKillProcesses   []string
	processLister          host.ProcessLister
	processSignaler        host.Signaler
	l7Mgr                  = network.NewL7FaultManager(ensureC2ControlPlanePreserved)
	k8sRunner              *k8s.FaultRunner
	immediateTelemetryChan = make(chan protocol.TelemetryFrame, 20)
)

func getK8sRunner() *k8s.FaultRunner {
	hostMgrMu.RLock()
	kr := k8sRunner
	hostMgrMu.RUnlock()
	return kr
}

func setK8sRunner(kr *k8s.FaultRunner) {
	hostMgrMu.Lock()
	k8sRunner = kr
	hostMgrMu.Unlock()
}

func emitK8sStatusAck(fuseMgr *safety.SafetyFuseManager, agentID, commandID, reason string, cleared []string, err error) {
	if fuseMgr == nil {
		return
	}
	ack := protocol.RollbackAck{
		Type:           protocol.FrameRollbackAck,
		AgentID:        agentID,
		CommandID:      commandID,
		Reason:         reason,
		ClearedActions: cleared,
		Success:        err == nil,
		Timestamp:      time.Now().UTC(),
	}
	if err != nil {
		ack.Error = err.Error()
	}
	fuseMgr.EmitAck(ack)
}

func resolveAgentMode(k8sFlag bool) (string, error) {
	if k8sFlag {
		return protocol.AgentModeKubernetes, nil
	}
	raw := strings.ToLower(strings.TrimSpace(os.Getenv("AGENT_MODE")))
	switch raw {
	case "", protocol.AgentModeHost:
		return protocol.AgentModeHost, nil
	case protocol.AgentModeKubernetes, "k8s":
		return protocol.AgentModeKubernetes, nil
	default:
		return "", fmt.Errorf("invalid AGENT_MODE %q: expected %q or %q", raw, protocol.AgentModeHost, protocol.AgentModeKubernetes)
	}
}

func setAllowedKillProcesses(procs []string) {
	hostMgrMu.Lock()
	allowedKillProcesses = dedupeStrings(procs)
	hostMgrMu.Unlock()
}

func getAllowedKillProcesses() []string {
	hostMgrMu.RLock()
	defer hostMgrMu.RUnlock()
	if len(allowedKillProcesses) == 0 {
		return nil
	}
	out := make([]string, len(allowedKillProcesses))
	copy(out, allowedKillProcesses)
	return out
}

func getL7Manager() *network.L7FaultManager {
	hostMgrMu.RLock()
	mgr := l7Mgr
	hostMgrMu.RUnlock()
	return mgr
}

func setL7Manager(mgr *network.L7FaultManager) {
	hostMgrMu.Lock()
	l7Mgr = mgr
	hostMgrMu.Unlock()
}

func setDiskManager(dm *host.DiskManager) {
	hostMgrMu.Lock()
	diskMgr = dm
	hostMgrMu.Unlock()
}

func getDiskManager() (*host.DiskManager, error) {
	hostMgrMu.RLock()
	dm := diskMgr
	hostMgrMu.RUnlock()
	if dm != nil {
		return dm, nil
	}
	hostMgrMu.Lock()
	defer hostMgrMu.Unlock()
	if diskMgr == nil {
		dm, err := host.NewDiskManager(getEnv("CHAOS_DISK_DIR", host.DefaultDiskWorkDir))
		if err != nil {
			return nil, err
		}
		diskMgr = dm
	}
	return diskMgr, nil
}

// wsSession serializes all WebSocket writes and graceful close frames across goroutines.
type wsSession struct {
	mu   sync.Mutex
	conn *websocket.Conn
}

func (s *wsSession) Set(c *websocket.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.conn = c
}

func (s *wsSession) Clear(c *websocket.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == c {
		s.conn = nil
	}
}

func (s *wsSession) WriteText(data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil {
		return errNotConnected
	}
	_ = s.conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
	return s.conn.WriteMessage(websocket.TextMessage, data)
}

func (s *wsSession) CloseGracefully(reason string) {
	s.mu.Lock()
	c := s.conn
	s.conn = nil
	if c == nil {
		s.mu.Unlock()
		return
	}
	deadline := time.Now().Add(wsWriteTimeout)
	_ = c.WriteControl(
		websocket.CloseMessage,
		websocket.FormatCloseMessage(websocket.CloseNormalClosure, reason),
		deadline,
	)
	_ = c.Close()
	s.mu.Unlock()
}

func getCurrentTarget() string {
	targetMutex.RLock()
	defer targetMutex.RUnlock()
	return currentTarget
}

func getSecondaryTargets(primary string) []string {
	targetMutex.RLock()
	defer targetMutex.RUnlock()
	out := make([]string, 0, len(configuredTargets))
	for _, tgt := range configuredTargets {
		clean := strings.TrimSpace(tgt)
		if clean == "" || clean == primary {
			continue
		}
		out = append(out, clean)
	}
	return out
}

func setConfiguredTargets(targets []string) {
	targetMutex.Lock()
	defer targetMutex.Unlock()
	out := dedupeStrings(targets)
	if len(out) > 0 {
		configuredTargets = out
	}
}

func getCurrentProbeConfig() (string, int) {
	targetMutex.RLock()
	defer targetMutex.RUnlock()
	return currentProbeType, currentProbePort
}

func setCurrentTarget(newTarget string) {
	targetMutex.Lock()
	defer targetMutex.Unlock()
	trimmed := strings.TrimSpace(newTarget)
	if trimmed == "" {
		return
	}
	currentTarget = trimmed
	found := false
	for _, existing := range configuredTargets {
		if existing == trimmed {
			found = true
			break
		}
	}
	if !found {
		configuredTargets = append(configuredTargets, trimmed)
	}
	log.Printf("Active target updated to: %s\n", currentTarget)
}

func setCurrentProbeConfig(probeType string, probePort int) {
	targetMutex.Lock()
	defer targetMutex.Unlock()
	currentProbeType = network.NormalizeProbeType(probeType)
	currentProbePort = probePort
	log.Printf("Active probe updated to: type=%s port=%d\n", currentProbeType, currentProbePort)
}

func setActiveAssertions(executionID string, specs []protocol.AssertionSpec) {
	assertionMutex.Lock()
	defer assertionMutex.Unlock()
	if len(specs) == 0 {
		activeExecutionID = ""
		activeAssertions = nil
		return
	}
	copied := make([]protocol.AssertionSpec, len(specs))
	copy(copied, specs)
	activeExecutionID = strings.TrimSpace(executionID)
	activeAssertions = copied
}

func clearActiveAssertions() {
	assertionMutex.Lock()
	defer assertionMutex.Unlock()
	activeExecutionID = ""
	activeAssertions = nil
}

func getActiveAssertions() (string, []protocol.AssertionSpec) {
	assertionMutex.RLock()
	defer assertionMutex.RUnlock()
	if len(activeAssertions) == 0 {
		return "", nil
	}
	copied := make([]protocol.AssertionSpec, len(activeAssertions))
	copy(copied, activeAssertions)
	return activeExecutionID, copied
}

func runAndSendAssertions(ctx context.Context, session *wsSession, agentID string) error {
	execID, specs := getActiveAssertions()
	if len(specs) == 0 {
		return nil
	}
	assertCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	results := network.RunAssertionsConcurrently(assertCtx, specs)
	frame := protocol.AssertionFrame{
		Type:        protocol.FrameAssertionResult,
		AgentID:     agentID,
		ExecutionID: execID,
		Results:     results,
		Timestamp:   time.Now().UTC(),
	}
	payload, err := json.Marshal(frame)
	if err != nil {
		return err
	}
	return session.WriteText(payload)
}

func sanitizeTarget(target string) string {
	clean := strings.TrimSpace(target)
	if ip := net.ParseIP(clean); ip != nil {
		return ip.String()
	}
	for _, ch := range clean {
		if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '-') {
			return "8.8.8.8"
		}
	}
	return clean
}

func ensureC2ControlPlanePreserved() {
	if c2ControlHost == "" || c2ControlPort <= 0 {
		return
	}
	host := sanitizeTarget(c2ControlHost)
	if host == "" {
		return
	}
	// Management-plane self-preservation: always allow TCP traffic to the active C2 WebSocket
	// so iptables faults can never orphan the agent from remote rollback commands.
	// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
	exec.Command("sh", "-c", fmt.Sprintf("iptables -C OUTPUT -d %s -p tcp --dport %d -j ACCEPT 2>/dev/null || iptables -I OUTPUT 1 -d %s -p tcp --dport %d -j ACCEPT", host, c2ControlPort, host, c2ControlPort)).Run()
}

func cleanupTargets() []string {
	candidates := []string{sanitizeTarget(getCurrentTarget()), "8.8.8.8", "8.8.4.4", "9.9.9.9"}
	return dedupeStrings(candidates)
}

func clearDrop() {
	targets := cleanupTargets()
	for i := 0; i < 5; i++ {
		for _, target := range targets {
			// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
			exec.Command("sh", "-c", fmt.Sprintf("iptables -D OUTPUT -d %s -j DROP 2>/dev/null", target)).Run()
		}
	}
}

func clearPacketLoss() {
	targets := cleanupTargets()
	for i := 0; i < 5; i++ {
		for _, target := range targets {
			// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
			exec.Command("sh", "-c", fmt.Sprintf("iptables -D OUTPUT -d %s -m statistic --mode random --probability 0.4 -j DROP 2>/dev/null", target)).Run()
		}
	}
}

func clearLatency() {
	exec.Command("sh", "-c", "IFACE=$(ip route show default | awk '{print $5}' | head -n1); [ -n \"$IFACE\" ] && tc qdisc del dev $IFACE root 2>/dev/null").Run()
}

func clearDNS() {
	if mgr := getL7Manager(); mgr != nil {
		_ = mgr.ClearDNSFaults()
	}
	for i := 0; i < 5; i++ {
		exec.Command("sh", "-c", "iptables -D OUTPUT -p udp --dport 53 -j DROP 2>/dev/null").Run()
		exec.Command("sh", "-c", "iptables -D OUTPUT -p tcp --dport 53 -j DROP 2>/dev/null").Run()
	}
	clearLatency()
}

func clearChaos() {
	clearDrop()
	clearPacketLoss()
	clearLatency()
	clearDNS()
	if mgr := getL7Manager(); mgr != nil {
		_ = mgr.ClearAllL7Faults()
	}
	clearActiveAssertions()
	if stressMgr != nil {
		_ = stressMgr.StopAll()
	}
	hostMgrMu.RLock()
	dm := diskMgr
	hostMgrMu.RUnlock()
	if dm != nil {
		_ = dm.CleanupAll()
	}
	if kr := getK8sRunner(); kr != nil {
		_ = kr.CleanupAll()
	}
	network.RestoreBGPNeighbor(bgpASN, bgpPeer)
	bgpMutex.Lock()
	bgpPeerDropped = false
	lastConvergenceMs = 0
	bgpMutex.Unlock()
}

func armFault(fuseMgr *safety.SafetyFuseManager, cmd protocol.FaultCommand) {
	if fuseMgr == nil {
		return
	}
	dur := fuseMgr.Arm(cmd.Action, cmd.CommandID, cmd.DurationSec)
	if dur > 0 {
		log.Printf("[SafetyFuse] Armed %s auto-rollback timer for action=%s", dur, cmd.Action)
	} else {
		log.Printf("[SafetyFuse] Unbounded fault authorized for action=%s (protected by C2 disconnect fuse & SIGTERM)", cmd.Action)
	}
}

func executeChaos(ctx context.Context, cmd protocol.FaultCommand, agentID string, fuseMgr *safety.SafetyFuseManager) {
	log.Printf("Executing Chaos: Action=[%s], Target=[%s], TargetIP=[%s]\n", cmd.Action, cmd.Target, cmd.TargetIP)

	switch cmd.Action {
	case protocol.ActionSetAssertions:
		setActiveAssertions(cmd.ExecutionID, cmd.Assertions)
		log.Printf("SUCCESS: Active steady-state assertions updated (execution_id=%s, count=%d)\n", cmd.ExecutionID, len(cmd.Assertions))

	case protocol.ActionClearAssertions:
		clearActiveAssertions()
		log.Println("SUCCESS: Active steady-state assertions cleared!")

	case protocol.ActionStressCPU:
		workers, loadPct := stressMgr.StartCPU(cmd.CPUWorkers, cmd.CPULoadPct)
		armFault(fuseMgr, cmd)
		log.Printf("SUCCESS: CPU stress started (workers=%d, load_pct=%d%%)\n", workers, loadPct)

	case protocol.ActionClearStressCPU:
		stressMgr.StopCPU()
		if fuseMgr != nil {
			fuseMgr.ClearActions(cmd.CommandID, protocol.ActionStressCPU)
		}
		log.Println("SUCCESS: CPU stress stopped!")

	case protocol.ActionStressMemory:
		targetBytes, err := stressMgr.StartMemory(cmd.MemoryMB, cmd.MemoryPct)
		if err != nil {
			log.Printf("stress_memory rejected: %v\n", err)
			return
		}
		armFault(fuseMgr, cmd)
		log.Printf("SUCCESS: Memory stress started (target=%.1f MB, max_cap=%d%%)\n", float64(targetBytes)/(1024*1024), host.MaxMemoryCapPct)

	case protocol.ActionClearStressMemory:
		stressMgr.StopMemory()
		if fuseMgr != nil {
			fuseMgr.ClearActions(cmd.CommandID, protocol.ActionStressMemory)
		}
		log.Println("SUCCESS: Memory stress stopped and freed!")

	case protocol.ActionStressDiskIO:
		dm, err := getDiskManager()
		if err != nil {
			log.Printf("stress_disk_io rejected: %v\n", err)
			return
		}
		workers, blockKB, err := dm.StartDiskIO(cmd.DiskIOWorkers, cmd.DiskIOBlockKB)
		if err != nil {
			log.Printf("stress_disk_io failed: %v\n", err)
			return
		}
		armFault(fuseMgr, cmd)
		log.Printf("SUCCESS: Disk I/O stress started (workers=%d, block_kb=%d, dir=%s)\n", workers, blockKB, dm.WorkDir())

	case protocol.ActionClearDiskIO:
		if dm, err := getDiskManager(); err == nil {
			if stopErr := dm.StopDiskIO(); stopErr != nil {
				log.Printf("clear_disk_io warning: %v\n", stopErr)
			}
		}
		if fuseMgr != nil {
			fuseMgr.ClearActions(cmd.CommandID, protocol.ActionStressDiskIO)
		}
		log.Println("SUCCESS: Disk I/O stress stopped!")

	case protocol.ActionFillDisk:
		dm, err := getDiskManager()
		if err != nil {
			log.Printf("fill_disk rejected: %v\n", err)
			return
		}
		targetBytes, err := dm.StartDiskFill(cmd.DiskFillMB)
		if err != nil {
			log.Printf("fill_disk rejected: %v\n", err)
			return
		}
		armFault(fuseMgr, cmd)
		log.Printf("SUCCESS: Safe temp disk fill started (target=%.1f MB, dir=%s)\n", float64(targetBytes)/(1024*1024), dm.WorkDir())

	case protocol.ActionClearDiskFill:
		if dm, err := getDiskManager(); err == nil {
			if stopErr := dm.StopDiskFill(); stopErr != nil {
				log.Printf("clear_disk_fill warning: %v\n", stopErr)
			}
		}
		if fuseMgr != nil {
			fuseMgr.ClearActions(cmd.CommandID, protocol.ActionFillDisk)
		}
		log.Println("SUCCESS: Temp disk fill cleared!")

	case protocol.ActionKillProcess:
		allowlist := getAllowedKillProcesses()
		hostMgrMu.RLock()
		lister := processLister
		signaler := processSignaler
		hostMgrMu.RUnlock()

		outcome, err := host.KillAllowlistedProcess(cmd.ProcessName, cmd.Signal, allowlist, lister, signaler)
		if err != nil {
			log.Printf("kill_process denied/failed (process=%q, signal=%q): %v\n", cmd.ProcessName, cmd.Signal, err)
			if fuseMgr != nil {
				fuseMgr.EmitAck(protocol.RollbackAck{
					Type:      protocol.FrameRollbackAck,
					AgentID:   agentID,
					CommandID: cmd.CommandID,
					Reason:    "kill_process_denied",
					Success:   false,
					Error:     err.Error(),
					Timestamp: time.Now().UTC(),
				})
			}
			return
		}
		log.Printf("SUCCESS: kill_process sent %s to %d PID(s) for process=%q (skipped_protected=%d)\n",
			outcome.Signal, len(outcome.KilledPIDs), outcome.ProcessName, outcome.SkippedPIDs)
		if fuseMgr != nil {
			fuseMgr.EmitAck(protocol.RollbackAck{
				Type:           protocol.FrameRollbackAck,
				AgentID:        agentID,
				CommandID:      cmd.CommandID,
				Reason:         fmt.Sprintf("kill_process_completed:process=%s,signal=%s,killed=%d", outcome.ProcessName, outcome.Signal, len(outcome.KilledPIDs)),
				ClearedActions: []string{protocol.ActionKillProcess},
				Success:        true,
				Timestamp:      time.Now().UTC(),
			})
		}

	case protocol.ActionInjectTCPFault:
		mgr := getL7Manager()
		if mgr == nil {
			log.Println("inject_tcp_fault failed: L7 fault manager unavailable")
			return
		}
		if err := mgr.ApplyTCPFault(cmd.TargetIP, cmd.TargetPort, cmd.TCPMode, c2ControlHost, c2ControlPort); err != nil {
			log.Printf("inject_tcp_fault rejected: %v\n", err)
			return
		}
		armFault(fuseMgr, cmd)
		mode := cmd.TCPMode
		if strings.TrimSpace(mode) == "" {
			mode = "drop"
		}
		log.Printf("SUCCESS: Port-scoped TCP fault applied (target_ip=%q, port=%d, mode=%s)!\n", cmd.TargetIP, cmd.TargetPort, mode)

	case protocol.ActionClearTCPFault:
		if mgr := getL7Manager(); mgr != nil {
			if err := mgr.ClearTCPFaults(); err != nil {
				log.Printf("clear_tcp_fault warning: %v\n", err)
			}
		}
		if fuseMgr != nil {
			fuseMgr.ClearActions(cmd.CommandID, protocol.ActionInjectTCPFault)
		}
		log.Println("SUCCESS: Port-scoped TCP fault rules removed!")

	case protocol.ActionK8sPodKill:
		kr := getK8sRunner()
		if kr == nil {
			log.Println("k8s_pod_kill denied: agent is running in host mode (enable AGENT_MODE=kubernetes or --k8s)")
			emitK8sStatusAck(fuseMgr, agentID, cmd.CommandID, "k8s_pod_kill_denied", nil, errors.New("kubernetes mode is not enabled on this agent"))
			return
		}
		killed, err := kr.KillPod(ctx, cmd.K8sNamespace, cmd.K8sPodName, cmd.K8sLabelSelector, nil)
		if err != nil {
			log.Printf("k8s_pod_kill denied/failed (ns=%q, pod=%q, selector=%q): %v\n", cmd.K8sNamespace, cmd.K8sPodName, cmd.K8sLabelSelector, err)
			emitK8sStatusAck(fuseMgr, agentID, cmd.CommandID, "k8s_pod_kill_denied", nil, err)
			return
		}
		log.Printf("SUCCESS: k8s_pod_kill deleted pod %s/%s!\n", killed.Namespace, killed.PodName)
		emitK8sStatusAck(fuseMgr, agentID, cmd.CommandID, fmt.Sprintf("k8s_pod_kill_completed:%s/%s", killed.Namespace, killed.PodName), []string{protocol.ActionK8sPodKill}, nil)

	case protocol.ActionK8sContainerPause:
		kr := getK8sRunner()
		if kr == nil {
			log.Println("k8s_container_pause denied: agent is running in host mode (enable AGENT_MODE=kubernetes or --k8s)")
			emitK8sStatusAck(fuseMgr, agentID, cmd.CommandID, "k8s_container_pause_denied", nil, errors.New("kubernetes mode is not enabled on this agent"))
			return
		}
		target, err := kr.PauseContainer(ctx, cmd.K8sNamespace, cmd.K8sPodName, cmd.K8sLabelSelector, cmd.K8sContainerName)
		if err != nil {
			log.Printf("k8s_container_pause rejected/failed: %v\n", err)
			emitK8sStatusAck(fuseMgr, agentID, cmd.CommandID, "k8s_container_pause_denied", nil, err)
			return
		}
		armFault(fuseMgr, cmd)
		log.Printf("SUCCESS: k8s_container_pause froze %s/%s/%s!\n", target.Namespace, target.PodName, target.ContainerName)

	case protocol.ActionK8sContainerUnpause:
		kr := getK8sRunner()
		if kr == nil {
			log.Println("k8s_container_unpause ignored: agent is running in host mode")
			return
		}
		n, err := kr.UnpauseContainer(ctx, cmd.K8sNamespace, cmd.K8sPodName, cmd.K8sLabelSelector, cmd.K8sContainerName)
		if err != nil {
			log.Printf("k8s_container_unpause warning: %v\n", err)
			emitK8sStatusAck(fuseMgr, agentID, cmd.CommandID, "k8s_container_unpause_failed", nil, err)
			return
		}
		if fuseMgr != nil && kr.ActivePausedCount() == 0 {
			fuseMgr.ClearActions(cmd.CommandID, protocol.ActionK8sContainerPause)
		}
		log.Printf("SUCCESS: k8s_container_unpause thawed %d container(s)!\n", n)

	case protocol.ActionK8sPodNetem:
		kr := getK8sRunner()
		if kr == nil {
			log.Println("k8s_pod_netem denied: agent is running in host mode (enable AGENT_MODE=kubernetes or --k8s)")
			emitK8sStatusAck(fuseMgr, agentID, cmd.CommandID, "k8s_pod_netem_denied", nil, errors.New("kubernetes mode is not enabled on this agent"))
			return
		}
		spec := k8s.PodNetemSpec{LatencyMs: cmd.LatencyMs, LossPct: cmd.LossPct}
		target, err := kr.ApplyPodNetem(ctx, cmd.K8sNamespace, cmd.K8sPodName, cmd.K8sLabelSelector, spec)
		if err != nil {
			log.Printf("k8s_pod_netem rejected/failed: %v\n", err)
			emitK8sStatusAck(fuseMgr, agentID, cmd.CommandID, "k8s_pod_netem_denied", nil, err)
			return
		}
		armFault(fuseMgr, cmd)
		log.Printf("SUCCESS: k8s_pod_netem applied (delay=%dms, loss=%.2f%%) to %s/%s!\n", spec.LatencyMs, spec.LossPct, target.Namespace, target.PodName)

	case protocol.ActionK8sClearPodNetem:
		kr := getK8sRunner()
		if kr == nil {
			log.Println("k8s_clear_pod_netem ignored: agent is running in host mode")
			return
		}
		n, err := kr.ClearPodNetem(ctx, cmd.K8sNamespace, cmd.K8sPodName, cmd.K8sLabelSelector)
		if err != nil {
			log.Printf("k8s_clear_pod_netem warning: %v\n", err)
			emitK8sStatusAck(fuseMgr, agentID, cmd.CommandID, "k8s_clear_pod_netem_failed", nil, err)
			return
		}
		if fuseMgr != nil && kr.ActiveNetemCount() == 0 {
			fuseMgr.ClearActions(cmd.CommandID, protocol.ActionK8sPodNetem)
		}
		log.Printf("SUCCESS: k8s_clear_pod_netem cleared %d pod(s)!\n", n)

	case "set_target":
		if cmd.TargetIP != "" {
			if fuseMgr != nil && fuseMgr.HasActiveFaults() {
				fuseMgr.OperatorRestore(cmd.CommandID)
			} else {
				clearChaos()
			}
			setCurrentTarget(cmd.TargetIP)
			if cmd.ProbeType != "" {
				setCurrentProbeConfig(cmd.ProbeType, cmd.ProbePort)
			}
			log.Printf("SUCCESS: Active target changed to [%s] (probe=%s)\n", cmd.TargetIP, cmd.ProbeType)
		}

	case "trace_path":
		go func(tgt string) {
			if tgt == "" {
				tgt = getCurrentTarget()
			}
			tCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
			defer cancel()
			hops := network.TracePath(tCtx, tgt, 15)
			if len(hops) > 0 {
				if encoded, err := json.Marshal(hops); err == nil {
					bgpMutex.Lock()
					lastPathHopsJSON = string(encoded)
					bgpMutex.Unlock()
				}
			}
		}(cmd.TargetIP)

	case "drop_all_traffic":
		clearDrop()
		ensureC2ControlPlanePreserved()
		target := sanitizeTarget(getCurrentTarget())
		// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
		exec.Command("sh", "-c", fmt.Sprintf("iptables -A OUTPUT -d %s -j DROP", target)).Run()
		armFault(fuseMgr, cmd)
		log.Printf("SUCCESS: traffic to [%s] dropped (C2 control plane preserved)!\n", target)

	case "clear_drop":
		clearDrop()
		if fuseMgr != nil {
			fuseMgr.ClearActions(cmd.CommandID, "drop_all_traffic")
		}
		log.Println("SUCCESS: drop rule removed!")

	case "packet_loss":
		clearPacketLoss()
		ensureC2ControlPlanePreserved()
		target := sanitizeTarget(getCurrentTarget())
		// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
		exec.Command("sh", "-c", fmt.Sprintf("iptables -A OUTPUT -d %s -m statistic --mode random --probability 0.4 -j DROP", target)).Run()
		armFault(fuseMgr, cmd)
		log.Printf("SUCCESS: 40%% packet loss injected to [%s]!\n", target)

	case "inject_packet_loss":
		clearLatency()
		exec.Command("sh", "-c", "IFACE=$(ip route show default | awk '{print $5}' | head -n1); [ -n \"$IFACE\" ] && tc qdisc add dev $IFACE root netem loss 20%").Run()
		armFault(fuseMgr, cmd)
		log.Println("SUCCESS: 20% packet loss injected via tc netem!")

	case "clear_packet_loss":
		clearPacketLoss()
		clearLatency()
		if fuseMgr != nil {
			fuseMgr.ClearActions(cmd.CommandID, "packet_loss", "inject_packet_loss")
		}
		log.Println("SUCCESS: packet loss rule removed!")

	case "add_latency", "inject_latency":
		clearLatency()
		exec.Command("sh", "-c", "IFACE=$(ip route show default | awk '{print $5}' | head -n1); [ -n \"$IFACE\" ] && tc qdisc add dev $IFACE root netem delay 100ms").Run()
		armFault(fuseMgr, cmd)
		log.Println("SUCCESS: +100ms network delay injected via tc netem!")

	case "clear_latency":
		clearLatency()
		if fuseMgr != nil {
			fuseMgr.ClearActions(cmd.CommandID, "add_latency", "inject_latency")
		}
		log.Println("SUCCESS: latency delay rule removed!")

	case "add_jitter":
		clearLatency()
		exec.Command("sh", "-c", "IFACE=$(ip route show default | awk '{print $5}' | head -n1); [ -n \"$IFACE\" ] && tc qdisc add dev $IFACE root netem delay 100ms 25ms").Run()
		armFault(fuseMgr, cmd)
		log.Println("SUCCESS: Jitter (100ms ±25ms) injected!")

	case "clear_jitter":
		clearLatency()
		if fuseMgr != nil {
			fuseMgr.ClearActions(cmd.CommandID, "add_jitter")
		}
		log.Println("SUCCESS: Jitter rule removed!")

	case "corrupt_packets":
		clearLatency()
		exec.Command("sh", "-c", "IFACE=$(ip route show default | awk '{print $5}' | head -n1); [ -n \"$IFACE\" ] && tc qdisc add dev $IFACE root netem corrupt 5%").Run()
		armFault(fuseMgr, cmd)
		log.Println("SUCCESS: 5% packet corruption injected!")

	case "clear_corruption":
		clearLatency()
		if fuseMgr != nil {
			fuseMgr.ClearActions(cmd.CommandID, "corrupt_packets")
		}
		log.Println("SUCCESS: packet corruption rule removed!")

	case "throttle_bandwidth":
		clearLatency()
		rate := cmd.RateKbps
		if rate <= 0 {
			rate = 1024
		}
		burst := 32
		if rate > 1024 {
			burst = rate / 32
		}
		// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
		exec.Command("sh", "-c", fmt.Sprintf("IFACE=$(ip route show default | awk '{print $5}' | head -n1); [ -n \"$IFACE\" ] && tc qdisc add dev $IFACE root tbf rate %dkbit burst %dkbit latency 50ms", rate, burst)).Run()
		armFault(fuseMgr, cmd)
		log.Printf("SUCCESS: Bandwidth throttled to %d kbps (burst: %d kbit) via tc tbf!\n", rate, burst)

	case "clear_throttle":
		clearLatency()
		if fuseMgr != nil {
			fuseMgr.ClearActions(cmd.CommandID, "throttle_bandwidth")
		}
		log.Println("SUCCESS: Bandwidth throttling rule removed!")

	case "duplicate_packets":
		clearLatency()
		pct := cmd.DuplicatePct
		if pct <= 0 {
			pct = 10
		}
		// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
		exec.Command("sh", "-c", fmt.Sprintf("IFACE=$(ip route show default | awk '{print $5}' | head -n1); [ -n \"$IFACE\" ] && tc qdisc add dev $IFACE root netem duplicate %d%% reorder 25%% 50%%", pct)).Run()
		armFault(fuseMgr, cmd)
		log.Printf("SUCCESS: %d%% packet duplication and reordering injected via tc netem!\n", pct)

	case "clear_duplication":
		clearLatency()
		if fuseMgr != nil {
			fuseMgr.ClearActions(cmd.CommandID, "duplicate_packets")
		}
		log.Println("SUCCESS: Packet duplication rule removed!")

	case "inject_dns_failure":
		clearDNS()
		ensureC2ControlPlanePreserved()
		dnsMode := strings.ToLower(strings.TrimSpace(cmd.DNSMode))
		switch dnsMode {
		case "delay":
			delay := cmd.DNSDelayMs
			if delay <= 0 {
				delay = 2000
			}
			// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
			exec.Command("sh", "-c", fmt.Sprintf("IFACE=$(ip route show default | awk '{print $5}' | head -n1); [ -n \"$IFACE\" ] && tc qdisc add dev $IFACE root handle 1: prio && tc qdisc add dev $IFACE parent 1:3 netem delay %dms && tc filter add dev $IFACE protocol ip parent 1:0 prio 3 u32 match ip dport 53 0xffff flowid 1:3", delay)).Run()
			log.Printf("SUCCESS: DNS query delay (%dms) injected on port 53!\n", delay)
		case "nxdomain":
			mgr := getL7Manager()
			if mgr == nil {
				log.Println("inject_dns_failure (nxdomain) failed: L7 fault manager unavailable")
				return
			}
			port, err := mgr.StartDNSNXDomain(cmd.DNSTargetDomain, c2ControlHost)
			if err != nil {
				log.Printf("inject_dns_failure (nxdomain) failed: %v\n", err)
				return
			}
			log.Printf("SUCCESS: DNS NXDOMAIN responder active on 127.0.0.1:%d (domain=%q)!\n", port, cmd.DNSTargetDomain)
		default:
			mgr := getL7Manager()
			if mgr != nil {
				if err := mgr.ApplyDNSTimeout(); err != nil {
					log.Printf("inject_dns_failure (timeout) warning: %v\n", err)
				}
			} else {
				exec.Command("sh", "-c", "iptables -A OUTPUT -p udp --dport 53 -j DROP").Run()
				exec.Command("sh", "-c", "iptables -A OUTPUT -p tcp --dport 53 -j DROP").Run()
			}
			log.Println("SUCCESS: DNS resolution blocked/timed out (UDP/TCP port 53 dropped)!")
		}
		armFault(fuseMgr, cmd)

	case "clear_dns_failure", "clear_dns":
		clearDNS()
		if fuseMgr != nil {
			fuseMgr.ClearActions(cmd.CommandID, "inject_dns_failure")
		}
		log.Println("SUCCESS: DNS failure rules removed!")

	case "drop_bgp_peer":
		asn := bgpASN
		if cmd.ASN != 0 {
			asn = cmd.ASN
		}
		peer := bgpPeer
		if cmd.TargetIP != "" {
			peer = cmd.TargetIP
		}
		if err := network.ShutdownBGPNeighbor(asn, peer); err != nil {
			log.Printf("drop_bgp_peer notice: %v\n", err)
		} else {
			log.Printf("SUCCESS: BGP neighbor [%s] shut down!\n", peer)
		}
		bgpMutex.Lock()
		bgpPeerDropped = true
		bgpMutex.Unlock()
		armFault(fuseMgr, cmd)

	case "restore_bgp_peer":
		asn := bgpASN
		if cmd.ASN != 0 {
			asn = cmd.ASN
		}
		peer := bgpPeer
		if cmd.TargetIP != "" {
			peer = cmd.TargetIP
		}
		if err := network.RestoreBGPNeighbor(asn, peer); err != nil {
			log.Printf("restore_bgp_peer notice: %v\n", err)
		} else {
			log.Printf("SUCCESS: BGP neighbor [%s] restored!\n", peer)
		}
		bgpMutex.Lock()
		bgpPeerDropped = false
		bgpMutex.Unlock()
		if fuseMgr != nil {
			fuseMgr.ClearActions(cmd.CommandID, "drop_bgp_peer", "simulate_primary_link_cut", "flap_bgp_route")
		}

	case "restore_traffic":
		if fuseMgr != nil {
			fuseMgr.OperatorRestore(cmd.CommandID)
		} else {
			clearChaos()
		}
		log.Println("SUCCESS: all chaos restored (Traffic Flowing normally)!")

	case "simulate_primary_link_cut":
		asn := bgpASN
		peer := "10.10.10.12"
		log.Printf("Executing simulate_primary_link_cut on neighbor [%s] (AS %d)...\n", peer, asn)
		if err := network.ShutdownBGPNeighbor(asn, peer); err != nil {
			log.Printf("simulate_primary_link_cut notice: %v\n", err)
		} else {
			log.Printf("SUCCESS: Primary BGP peer [%s] severed! Waiting for failover to Path B...\n", peer)
		}
		bgpMutex.Lock()
		bgpPeerDropped = true
		bgpMutex.Unlock()
		armFault(fuseMgr, cmd)

	case "flap_bgp_route":
		asn := bgpASN
		if cmd.ASN != 0 {
			asn = cmd.ASN
		}
		peer := bgpPeer
		if cmd.TargetIP != "" {
			peer = cmd.TargetIP
		}
		count := 3
		if cmd.Count > 0 {
			count = cmd.Count
		}
		interval := 5 * time.Second
		if cmd.Interval > 0 {
			interval = time.Duration(cmd.Interval) * time.Second
		}

		armFault(fuseMgr, cmd)
		log.Printf("Executing flap_bgp_route on neighbor [%s] (AS %d): %d flaps, interval=%v\n", peer, asn, count, interval)

		go func() {
			target := getCurrentTarget()
			metricsChan := network.FlapBGPNeighbor(asn, peer, interval, count, target)
			for metric := range metricsChan {
				if ctx.Err() != nil {
					return
				}
				log.Printf("Flap cycle #%d result: Peer=%s, Convergence=%dms\n", metric.FlapIteration, metric.PeerIP, metric.ConvergenceMs)
				bgpMutex.Lock()
				totalFlapCount++
				lastConvergenceMs = int(metric.ConvergenceMs)
				currentFlaps := totalFlapCount
				bgpMutex.Unlock()

				select {
				case immediateTelemetryChan <- protocol.TelemetryFrame{
					AgentID:       agentID,
					TargetIP:      target,
					Status:        "UP",
					Latency:       "reconverged",
					ActivePeers:   network.GetActiveBGPPeers(false),
					ActiveNextHop: peer,
					ActivePath:    "Path A (router-2 Primary)",
					ConvergenceMs: int(metric.ConvergenceMs),
					FlapCount:     currentFlaps,
				}:
				default:
				}
			}
		}()

	default:
		log.Println("Unknown action:", cmd.Action)
	}
}

func getEnv(key, fallback string) string {
	if val := strings.TrimSpace(os.Getenv(key)); val != "" {
		return val
	}
	return fallback
}

func parseBoolEnv(key string) bool {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return false
	}
	v, err := strconv.ParseBool(raw)
	return err == nil && v
}

func parseDurationSecEnv(key string, fallbackSec int, allowZero bool) time.Duration {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return time.Duration(fallbackSec) * time.Second
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 || (n == 0 && !allowZero) {
		return time.Duration(fallbackSec) * time.Second
	}
	return time.Duration(n) * time.Second
}

func dedupeStrings(items []string) []string {
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		clean := strings.TrimSpace(item)
		if clean == "" {
			continue
		}
		if _, ok := seen[clean]; ok {
			continue
		}
		seen[clean] = struct{}{}
		out = append(out, clean)
	}
	return out
}

func parseTargetList(raw string) []string {
	return dedupeStrings(strings.Split(raw, ","))
}

func prependUniqueTarget(targets []string, primary string) []string {
	clean := strings.TrimSpace(primary)
	if clean == "" {
		return dedupeStrings(targets)
	}
	combined := make([]string, 0, len(targets)+1)
	combined = append(combined, clean)
	combined = append(combined, targets...)
	return dedupeStrings(combined)
}

func resolveConfigPath(flagPath string) string {
	if p := strings.TrimSpace(flagPath); p != "" {
		return p
	}
	if p := strings.TrimSpace(os.Getenv("CONFIG_PATH")); p != "" {
		return p
	}
	if _, err := os.Stat("config.yaml"); err == nil {
		return "config.yaml"
	}
	if _, err := os.Stat("/app/config.yaml"); err == nil {
		return "/app/config.yaml"
	}
	return "config.yaml"
}

// loadConfig loads baked-in YAML defaults and applies environment variable
// overrides on top so container deployments never require mounted config files.
func loadConfig(filePath string) (*AgentConfig, error) {
	cfg := &AgentConfig{
		AgentName: "active-node-1",
		Targets:   []string{"8.8.8.8", "8.8.4.4", "9.9.9.9"},
		BGPASN:    65001,
		BGPPeer:   "10.10.10.12",
		IP:        "127.0.0.1",
		Region:    "local-node",
		ProbeType: "icmp",
	}

	var fileErr error
	data, err := os.ReadFile(filePath)
	if err != nil {
		fileErr = err
	} else if err := yaml.Unmarshal(data, cfg); err != nil {
		return cfg, fmt.Errorf("failed to parse yaml: %w", err)
	}

	// Environment variables explicitly override YAML defaults.
	if v := strings.TrimSpace(os.Getenv("AGENT_NAME")); v != "" {
		cfg.AgentName = v
	}
	if v := strings.TrimSpace(os.Getenv("TARGETS")); v != "" {
		if parsed := parseTargetList(v); len(parsed) > 0 {
			cfg.Targets = parsed
		}
	}
	if v := strings.TrimSpace(os.Getenv("TARGET_IP")); v != "" {
		cfg.Targets = prependUniqueTarget(cfg.Targets, v)
	}
	if v := strings.TrimSpace(os.Getenv("BGP_ASN")); v != "" {
		if asn, convErr := strconv.Atoi(v); convErr == nil && asn > 0 {
			cfg.BGPASN = asn
		}
	}
	if v := strings.TrimSpace(os.Getenv("BGP_PEER")); v != "" {
		cfg.BGPPeer = v
	}
	if v := strings.TrimSpace(os.Getenv("AGENT_IP")); v != "" {
		cfg.IP = v
	}
	if v := strings.TrimSpace(os.Getenv("AGENT_REGION")); v != "" {
		cfg.Region = v
	}
	if v := strings.TrimSpace(os.Getenv("PROBE_TYPE")); v != "" {
		cfg.ProbeType = network.NormalizeProbeType(v)
	}
	if v := strings.TrimSpace(os.Getenv("PROBE_PORT")); v != "" {
		if port, convErr := strconv.Atoi(v); convErr == nil && port >= 0 {
			cfg.ProbePort = port
		}
	}
	if raw, ok := os.LookupEnv("ANONYMIZE_LOCAL_IP"); ok && strings.TrimSpace(raw) != "" {
		if parsed, convErr := strconv.ParseBool(strings.TrimSpace(raw)); convErr == nil {
			cfg.AnonymizeLocalIP = parsed
		}
	}
	if v := strings.TrimSpace(os.Getenv("ALLOWED_KILL_PROCESSES")); v != "" {
		cfg.AllowedKillProcesses = parseTargetList(v)
	}
	cfg.AllowedKillProcesses = dedupeStrings(cfg.AllowedKillProcesses)

	if cfg.AgentName == "" {
		cfg.AgentName = "active-node-1"
	}
	if len(cfg.Targets) == 0 {
		cfg.Targets = []string{"8.8.8.8"}
	} else {
		cfg.Targets = dedupeStrings(cfg.Targets)
	}
	if cfg.BGPASN <= 0 {
		cfg.BGPASN = 65001
	}
	if cfg.BGPPeer == "" {
		cfg.BGPPeer = "10.10.10.12"
	}
	if cfg.IP == "" {
		cfg.IP = "127.0.0.1"
	}
	if cfg.Region == "" {
		cfg.Region = "local-node"
	}
	cfg.ProbeType = network.NormalizeProbeType(cfg.ProbeType)

	return cfg, fileErr
}

func resolveAPIKey() (string, error) {
	for _, envKey := range []string{"C2_API_KEY", "HEALTEST_API_KEY", "API_KEY"} {
		if val := strings.TrimSpace(os.Getenv(envKey)); val != "" {
			return val, nil
		}
	}
	return "", errors.New("missing control-plane API key: set C2_API_KEY or HEALTEST_API_KEY")
}

func resolveC2URL() string {
	for _, envKey := range []string{"C2_URL", "HEALTEST_C2_URL"} {
		if val := strings.TrimSpace(os.Getenv(envKey)); val != "" {
			return val
		}
	}
	return defaultC2URL
}

func validateC2URL(rawURL string, allowInsecureWS bool) (*url.URL, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, errors.New("C2_URL is empty: set C2_URL=wss://<host>/ws/agent")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid C2_URL %q: %w", rawURL, err)
	}
	if parsed.Host == "" {
		return nil, fmt.Errorf("invalid C2_URL %q: missing host", rawURL)
	}

	switch strings.ToLower(parsed.Scheme) {
	case "wss":
		return parsed, nil
	case "ws":
		if !allowInsecureWS {
			return nil, fmt.Errorf("refusing unencrypted ws:// connection to %q: switch to wss:// for TLS transport, or set ALLOW_INSECURE_WS=true / --allow-insecure-ws for local lab testing", rawURL)
		}
		return parsed, nil
	default:
		return nil, fmt.Errorf("unsupported C2_URL scheme %q: expected wss:// (or ws:// with ALLOW_INSECURE_WS=true)", parsed.Scheme)
	}
}

func buildWebSocketDialer(caCertPath string) (*websocket.Dialer, error) {
	dialer := *websocket.DefaultDialer
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}

	if caPath := strings.TrimSpace(caCertPath); caPath != "" {
		caPEM, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("failed to read CA_CERT_PATH %q: %w", caPath, err)
		}
		pool, _ := x509.SystemCertPool()
		if pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("CA_CERT_PATH %q contains no valid PEM certificates", caPath)
		}
		tlsCfg.RootCAs = pool
		log.Printf("[TLS] Loaded custom CA certificate bundle from %s", caPath)
	}

	dialer.TLSClientConfig = tlsCfg
	return &dialer, nil
}

// nextBackoff returns an exponentially increasing reconnect delay starting at
// 1s (1s, 2s, 4s, 8s, 16s, capped at 30s) with ±20% jitter.
func nextBackoff(attempt int) time.Duration {
	return nextBackoffWithRand(attempt, rand.Float64())
}

func nextBackoffWithRand(attempt int, r float64) time.Duration {
	if attempt < 0 {
		attempt = 0
	}
	var base time.Duration
	if attempt >= 5 {
		base = backoffCap
	} else {
		base = backoffBase << attempt
		if base > backoffCap {
			base = backoffCap
		}
	}
	if r < 0 {
		r = 0
	} else if r > 1 {
		r = 1
	}
	factor := (1.0 - backoffJitter) + (2.0 * backoffJitter * r)
	delay := time.Duration(float64(base) * factor)
	if delay > backoffCap {
		delay = backoffCap
	}
	return delay
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func flushPendingAcks(session *wsSession, fuseMgr *safety.SafetyFuseManager, agentID string) error {
	pending := fuseMgr.DrainPendingAcks()
	for i, ack := range pending {
		ackBytes, err := json.Marshal(ack)
		if err != nil {
			continue
		}
		if err := session.WriteText(ackBytes); err != nil {
			for _, remaining := range pending[i:] {
				fuseMgr.RequeueAck(remaining)
			}
			return err
		}
		log.Printf("[%s] Flushed queued RollbackAck (reason=%s, success=%t)", agentID, ack.Reason, ack.Success)
	}
	return nil
}

func loadEnv(filePath string) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return
	}
	lines := strings.Split(string(data), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) == 2 {
			k := strings.TrimSpace(parts[0])
			v := strings.TrimSpace(parts[1])
			v = strings.Trim(v, `"'`)
			if os.Getenv(k) == "" {
				os.Setenv(k, v)
			}
		}
	}
}

func main() {
	configFlag := flag.String("config", "", "Path to YAML configuration file (overrides CONFIG_PATH)")
	allowInsecureWSFlag := flag.Bool("allow-insecure-ws", false, "Allow plaintext ws:// C2 connections (local lab testing only)")
	k8sFlag := flag.Bool("k8s", false, "Enable optional Kubernetes fault runner mode (equivalent to AGENT_MODE=kubernetes)")
	flag.Parse()

	loadEnv(".env")

	agentMode, err := resolveAgentMode(*k8sFlag)
	if err != nil {
		log.Fatalf("Fatal: %v", err)
	}

	cfgPath := resolveConfigPath(*configFlag)
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			log.Printf("Notice: config file %q not found, using built-in/env defaults", cfgPath)
		} else {
			log.Fatalf("Fatal: invalid configuration file %q: %v", cfgPath, err)
		}
	} else {
		log.Printf("Loaded configuration (%s): AgentName=%s, Targets=%v, BGP ASN=%d, Peer=%s, Probe=%s", cfgPath, cfg.AgentName, cfg.Targets, cfg.BGPASN, cfg.BGPPeer, cfg.ProbeType)
	}

	apiKey, err := resolveAPIKey()
	if err != nil {
		log.Fatalf("Fatal: %v", err)
	}

	allowInsecureWS := *allowInsecureWSFlag || parseBoolEnv("ALLOW_INSECURE_WS")
	c2URL := resolveC2URL()
	parsedC2URL, err := validateC2URL(c2URL, allowInsecureWS)
	if err != nil {
		log.Fatalf("Fatal: %v", err)
	}

	c2ControlHost, c2ControlPort = network.ExtractC2HostPort(c2URL)
	if strings.EqualFold(parsedC2URL.Scheme, "ws") {
		log.Printf("[SECURITY NOTICE] Plaintext ws:// transport enabled via ALLOW_INSECURE_WS / --allow-insecure-ws for %s (use wss:// in production).", parsedC2URL.Host)
	}

	wsDialer, err := buildWebSocketDialer(os.Getenv("CA_CERT_PATH"))
	if err != nil {
		log.Fatalf("Fatal: %v", err)
	}

	bgpASN = cfg.BGPASN
	bgpPeer = cfg.BGPPeer
	agentID := cfg.AgentName

	// GDPR edge-level anonymization
	if cfg.AnonymizeLocalIP {
		cfg.IP = ""
	}

	setCurrentProbeConfig(cfg.ProbeType, cfg.ProbePort)
	setConfiguredTargets(cfg.Targets)
	setCurrentTarget(cfg.Targets[0])
	setAllowedKillProcesses(cfg.AllowedKillProcesses)

	session := &wsSession{}
	allowUnbounded := parseBoolEnv("ALLOW_UNBOUNDED_FAULTS")
	defaultFuse := parseDurationSecEnv("DEFAULT_SAFETY_FUSE_SEC", 15, allowUnbounded)
	disconnectRollback := parseDurationSecEnv("DISCONNECT_ROLLBACK_SEC", 15, false)

	diskWorkDir := getEnv("CHAOS_DISK_DIR", host.DefaultDiskWorkDir)
	dm, err := host.NewDiskManager(diskWorkDir)
	if err != nil {
		log.Fatalf("Fatal: invalid CHAOS_DISK_DIR %q: %v", diskWorkDir, err)
	}
	setDiskManager(dm)

	fuseMgr := safety.NewSafetyFuseManager(safety.Config{
		AgentID:            agentID,
		DefaultFuse:        defaultFuse,
		DisconnectRollback: disconnectRollback,
		AllowUnbounded:     allowUnbounded,
		SendAck: func(ack protocol.RollbackAck) error {
			ackBytes, marshalErr := json.Marshal(ack)
			if marshalErr != nil {
				return marshalErr
			}
			if writeErr := session.WriteText(ackBytes); writeErr != nil {
				return writeErr
			}
			log.Printf("[%s] Sent RollbackAck (reason=%s, success=%t)", agentID, ack.Reason, ack.Success)
			return nil
		},
	})
	fuseMgr.RegisterCleanup("network", func() error {
		clearChaos()
		return nil
	})
	fuseMgr.RegisterCleanup("host_stress", stressMgr.StopAll)
	fuseMgr.RegisterCleanup("host_disk", dm.CleanupAll)
	fuseMgr.RegisterCleanup("network_l7", func() error {
		if mgr := getL7Manager(); mgr != nil {
			return mgr.ClearAllL7Faults()
		}
		return nil
	})

	var k8sInventoryChan chan protocol.K8sInventoryFrame
	if agentMode == protocol.AgentModeKubernetes {
		k8sCfg := k8s.LoadConfigFromEnv()
		k8sClient, clientErr := k8s.NewClientset(k8sCfg.KubeconfigPath)
		if clientErr != nil {
			log.Fatalf("Fatal: Kubernetes mode initialization failed: %v", clientErr)
		}
		kr := k8s.NewRunner(k8sClient, k8sCfg)
		setK8sRunner(kr)
		fuseMgr.RegisterCleanup("k8s", kr.CleanupAll)
		k8sInventoryChan = make(chan protocol.K8sInventoryFrame, 4)
		log.Printf("[%s] Kubernetes mode enabled (node=%q, pod=%s/%s, allowed_namespaces=%v)",
			agentID, k8sCfg.NodeName, k8sCfg.PodNamespace, k8sCfg.PodName, k8sCfg.AllowedNamespaces)
	}

	// Startup orphan cleanup before dialing C2: preserve C2 control-plane rules and purge leftover faults.
	log.Printf("[%s] Running startup orphan-rule cleanup...", agentID)
	ensureC2ControlPlanePreserved()
	fuseMgr.RunStartupCleanup()

	rootCtx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stopSignals()

	if kr := getK8sRunner(); kr != nil && k8sInventoryChan != nil {
		go kr.StreamInventory(rootCtx, agentID, k8s.DefaultInventoryInterval, k8sInventoryChan)
	}

	prober := mesh.NewProber(agentID, 2*time.Second)
	meshTelemetryChan := make(chan protocol.MeshTelemetryMessage, 20)
	go prober.Start(rootCtx, meshTelemetryChan)

	reconnectAttempt := 0
	for {
		if rootCtx.Err() != nil {
			log.Printf("[%s] Shutdown signal received; rolling back active faults...", agentID)
			fuseMgr.RollbackAll(safety.ReasonSignalShutdown)
			session.CloseGracefully("agent shutting down")
			return
		}

		log.Printf("[%s] Connecting to C2 Server at %s...", agentID, c2URL)
		headers := http.Header{}
		headers.Set("User-Agent", agentUserAgent)
		headers.Set("Authorization", "Bearer "+apiKey)
		headers.Set("X-API-Key", apiKey)

		conn, _, err := wsDialer.DialContext(rootCtx, c2URL, headers)
		if err != nil {
			if rootCtx.Err() != nil {
				log.Printf("[%s] Shutdown signal received during dial; rolling back active faults...", agentID)
				fuseMgr.RollbackAll(safety.ReasonSignalShutdown)
				return
			}
			delay := nextBackoff(reconnectAttempt)
			reconnectAttempt++
			log.Printf("[%s] Connection failed: %v. Retrying in %v...", agentID, err, delay.Round(10*time.Millisecond))
			if !sleepContext(rootCtx, delay) {
				log.Printf("[%s] Shutdown signal received during backoff; rolling back active faults...", agentID)
				fuseMgr.RollbackAll(safety.ReasonSignalShutdown)
				return
			}
			continue
		}

		session.Set(conn)
		log.Printf("[%s] Connected successfully to C2 Server!", agentID)

		var initialK8sInventory []protocol.K8sPodInfo
		if kr := getK8sRunner(); kr != nil {
			invCtx, invCancel := context.WithTimeout(rootCtx, 3*time.Second)
			if pods, invErr := kr.DiscoverPods(invCtx); invErr == nil {
				initialK8sInventory = pods
			} else {
				log.Printf("[%s] Initial K8s pod discovery warning: %v", agentID, invErr)
			}
			invCancel()
		}

		regMsg := protocol.AgentHello{
			Type:            protocol.FrameRegistration,
			ProtocolVersion: protocol.CurrentProtocolVersion,
			AgentID:         agentID,
			AgentName:       agentID,
			Targets:         cfg.Targets,
			IP:              cfg.IP,
			Port:            cfg.Port,
			Region:          cfg.Region,
			AgentMode:       agentMode,
			K8sInventory:    initialK8sInventory,
		}
		regBytes, marshalErr := json.Marshal(regMsg)
		if marshalErr != nil || session.WriteText(regBytes) != nil {
			log.Printf("[%s] Failed to send registration message; closing connection", agentID)
			session.Clear(conn)
			_ = conn.Close()
			delay := nextBackoff(reconnectAttempt)
			reconnectAttempt++
			if !sleepContext(rootCtx, delay) {
				fuseMgr.RollbackAll(safety.ReasonSignalShutdown)
				return
			}
			continue
		}

		log.Printf("[%s] Sent registration message (protocol %s) with targets: %v (Region: %s)", agentID, regMsg.ProtocolVersion, cfg.Targets, cfg.Region)
		reconnectAttempt = 0
		fuseMgr.OnC2Reconnected()

		if err := flushPendingAcks(session, fuseMgr, agentID); err != nil {
			log.Printf("[%s] Failed to flush queued RollbackAcks: %v", agentID, err)
		}

		done := make(chan struct{})
		go func(c *websocket.Conn) {
			defer close(done)
			for {
				_, message, readErr := c.ReadMessage()
				if readErr != nil {
					if rootCtx.Err() == nil {
						log.Printf("[%s] C2 connection lost: %v", agentID, readErr)
					}
					return
				}

				var meshUpdate protocol.MeshUpdateMessage
				if err := json.Unmarshal(message, &meshUpdate); err == nil && meshUpdate.Type == protocol.FrameMeshUpdate {
					log.Printf("[%s] Received mesh_update with %d peer(s)", agentID, len(meshUpdate.Peers))
					prober.UpdatePeers(meshUpdate.Peers)
					continue
				}

				var cmd protocol.FaultCommand
				if err := json.Unmarshal(message, &cmd); err == nil && cmd.Action != "" {
					executeChaos(rootCtx, cmd, agentID, fuseMgr)
				} else {
					log.Printf("[%s] >> Raw Message: %s", agentID, message)
				}
			}
		}(conn)

		ticker := time.NewTicker(2 * time.Second)
		connected := true
		tickCount := 0

		for connected {
			select {
			case <-rootCtx.Done():
				ticker.Stop()
				log.Printf("[%s] Shutdown signal received; rolling back active faults and closing WebSocket...", agentID)
				fuseMgr.RollbackAll(safety.ReasonSignalShutdown)
				session.CloseGracefully("agent shutting down")
				return

			case <-done:
				connected = false

			case meshPayload := <-meshTelemetryChan:
				jsonData, _ := json.Marshal(meshPayload)
				if err := session.WriteText(jsonData); err != nil {
					log.Printf("[%s] Failed to send mesh telemetry: %v", agentID, err)
					connected = false
				}

			case k8sInv := <-k8sInventoryChan:
				jsonData, _ := json.Marshal(k8sInv)
				if err := session.WriteText(jsonData); err != nil {
					log.Printf("[%s] Failed to send K8s inventory frame: %v", agentID, err)
					connected = false
				}

			case immediatePayload := <-immediateTelemetryChan:
				jsonData, _ := json.Marshal(immediatePayload)
				if err := session.WriteText(jsonData); err != nil {
					log.Printf("[%s] Failed to send immediate telemetry: %v", agentID, err)
					connected = false
					continue
				}
				log.Printf("[%s] Streamed immediate convergence metric to C2: %dms (flaps: %d)", agentID, immediatePayload.ConvergenceMs, immediatePayload.FlapCount)

			case <-ticker.C:
				ip := getCurrentTarget()
				probeType, probePort := getCurrentProbeConfig()
				probeTargets := []string{ip}
				secondaryTargets := []string(nil)
				if tickCount%3 == 0 {
					secondaryTargets = getSecondaryTargets(ip)
					probeTargets = append(probeTargets, secondaryTargets...)
				}
				tickCount++

				probeCtx, probeCancel := context.WithTimeout(rootCtx, 3*time.Second)
				probeResults := network.RunProbesConcurrently(probeCtx, probeType, probeTargets, probePort)
				probeCancel()
				probeRes := probeResults[ip]

				bgpMutex.RLock()
				isDropped := bgpPeerDropped
				convMs := lastConvergenceMs
				flaps := totalFlapCount
				prevNextHop := lastRecordedNextHop
				hopsJSON := lastPathHopsJSON
				bgpMutex.RUnlock()

				activePeers := network.GetActiveBGPPeers(isDropped)
				activeNextHop, activePath := network.GetActiveRoutePath(ip, isDropped)

				// Trigger background hop-by-hop path trace whenever BGP next-hop changes
				if activeNextHop != "" && activeNextHop != prevNextHop {
					bgpMutex.Lock()
					lastRecordedNextHop = activeNextHop
					bgpMutex.Unlock()
					go func(tgt string) {
						tCtx, tCancel := context.WithTimeout(rootCtx, 6*time.Second)
						defer tCancel()
						hops := network.TracePath(tCtx, tgt, 15)
						if len(hops) > 0 {
							if enc, encErr := json.Marshal(hops); encErr == nil {
								bgpMutex.Lock()
								lastPathHopsJSON = string(enc)
								bgpMutex.Unlock()
							}
						}
					}(ip)
				}

				payload := protocol.TelemetryFrame{
					AgentID:       agentID,
					TargetIP:      ip,
					Status:        probeRes.Status,
					Latency:       probeRes.LatencyStr,
					ActivePeers:   activePeers,
					ActiveNextHop: activeNextHop,
					ActivePath:    activePath,
					ConvergenceMs: convMs,
					FlapCount:     flaps,
					ProbeType:     probeRes.ProbeType,
					ProbePort:     probeRes.ProbePort,
					HTTPStatus:    probeRes.HTTPStatus,
					DNSMs:         probeRes.DNSMs,
					TCPMs:         probeRes.TCPMs,
					TLSMs:         probeRes.TLSMs,
					PathHopsJSON:  hopsJSON,
				}

				jsonData, _ := json.Marshal(payload)
				if err := session.WriteText(jsonData); err != nil {
					log.Printf("[%s] Failed to send telemetry: %v", agentID, err)
					connected = false
					continue
				}

				for _, secTarget := range secondaryTargets {
					secRes, ok := probeResults[secTarget]
					if !ok {
						continue
					}
					secPayload := protocol.TelemetryFrame{
						AgentID:       agentID,
						TargetIP:      secTarget,
						Status:        secRes.Status,
						Latency:       secRes.LatencyStr,
						ActivePeers:   activePeers,
						ActiveNextHop: activeNextHop,
						ActivePath:    activePath,
						ProbeType:     secRes.ProbeType,
						ProbePort:     secRes.ProbePort,
						HTTPStatus:    secRes.HTTPStatus,
						DNSMs:         secRes.DNSMs,
						TCPMs:         secRes.TCPMs,
						TLSMs:         secRes.TLSMs,
					}
					secBytes, _ := json.Marshal(secPayload)
					if err := session.WriteText(secBytes); err != nil {
						log.Printf("[%s] Failed to send telemetry for %s: %v", agentID, secTarget, err)
						connected = false
						break
					}
				}

				if connected {
					if err := runAndSendAssertions(rootCtx, session, agentID); err != nil {
						log.Printf("[%s] Failed to send assertion results: %v", agentID, err)
						connected = false
					}
				}
			}
		}

		ticker.Stop()
		session.Clear(conn)
		_ = conn.Close()

		if rootCtx.Err() != nil {
			fuseMgr.RollbackAll(safety.ReasonSignalShutdown)
			return
		}

		fuseMgr.OnC2Disconnected()
		delay := nextBackoff(reconnectAttempt)
		reconnectAttempt++
		log.Printf("[%s] Disconnected. Reconnecting in %v...", agentID, delay.Round(10*time.Millisecond))
		if !sleepContext(rootCtx, delay) {
			fuseMgr.RollbackAll(safety.ReasonSignalShutdown)
			return
		}
	}
}
