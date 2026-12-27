// Package main implements the HealTest Chaos Agent for network fault injection and telemetry probing.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"gopkg.in/yaml.v3"

	"github.com/HealTest/chaos-agent/mesh"
	"github.com/HealTest/chaos-agent/network"
	"github.com/HealTest/chaos-agent/pkg/protocol"
)

// AgentConfig holds runtime configuration loaded from config.yaml and environment variables.
type AgentConfig struct {
	AgentName        string   `yaml:"agent_name" json:"agent_name"`
	Targets          []string `yaml:"targets" json:"targets"`
	BGPASN           int      `yaml:"bgp_asn" json:"bgp_asn"`
	BGPPeer          string   `yaml:"bgp_peer" json:"bgp_peer"`
	IP               string   `yaml:"ip" json:"ip"`
	Port             int      `yaml:"port" json:"port"`
	Region           string   `yaml:"region" json:"region"`
	ProbeType        string   `yaml:"probe_type" json:"probe_type"`
	ProbePort        int      `yaml:"probe_port" json:"probe_port"`
	AnonymizeLocalIP bool     `yaml:"anonymize_local_ip" json:"anonymize_local_ip"`
}

var (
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
	immediateTelemetryChan = make(chan protocol.TelemetryFrame, 20)
)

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
	seen := make(map[string]struct{}, len(targets))
	out := make([]string, 0, len(targets))
	for _, tgt := range targets {
		clean := strings.TrimSpace(tgt)
		if clean == "" {
			continue
		}
		if _, ok := seen[clean]; ok {
			continue
		}
		seen[clean] = struct{}{}
		out = append(out, clean)
	}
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
	// Management-plane self-preservation (US-41): always allow established TCP traffic to C2 WebSocket
	// so drop_all_traffic can never orphan the agent from remote rollback commands.
	// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
	exec.Command("sh", "-c", fmt.Sprintf("iptables -C OUTPUT -d %s -p tcp --dport %d -j ACCEPT 2>/dev/null || iptables -I OUTPUT 1 -d %s -p tcp --dport %d -j ACCEPT", host, c2ControlPort, host, c2ControlPort)).Run()
}

func cleanupTargets() []string {
	candidates := []string{sanitizeTarget(getCurrentTarget()), "8.8.8.8", "8.8.4.4", "9.9.9.9"}
	seen := make(map[string]bool, len(candidates))
	out := make([]string, 0, len(candidates))
	for _, t := range candidates {
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
	}
	return out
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
	network.RestoreBGPNeighbor(bgpASN, bgpPeer)
	bgpMutex.Lock()
	bgpPeerDropped = false
	lastConvergenceMs = 0
	bgpMutex.Unlock()
}

func executeChaos(cmd protocol.FaultCommand) {
	log.Printf("Executing Chaos: Action=[%s], Target=[%s], TargetIP=[%s]\n", cmd.Action, cmd.Target, cmd.TargetIP)

	switch cmd.Action {
	case "set_target":
		if cmd.TargetIP != "" {
			clearChaos()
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
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			hops := network.TracePath(ctx, tgt, 15)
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
		log.Printf("SUCCESS: traffic to [%s] dropped (C2 control plane preserved)!\n", target)

	case "clear_drop":
		clearDrop()
		log.Println("SUCCESS: drop rule removed!")

	case "packet_loss":
		clearPacketLoss()
		target := sanitizeTarget(getCurrentTarget())
		// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
		exec.Command("sh", "-c", fmt.Sprintf("iptables -A OUTPUT -d %s -m statistic --mode random --probability 0.4 -j DROP", target)).Run()
		log.Printf("SUCCESS: 40%% packet loss injected to [%s]!\n", target)

	case "inject_packet_loss":
		clearLatency()
		exec.Command("sh", "-c", "IFACE=$(ip route show default | awk '{print $5}' | head -n1); [ -n \"$IFACE\" ] && tc qdisc add dev $IFACE root netem loss 20%").Run()
		log.Println("SUCCESS: 20% packet loss injected via tc netem!")

	case "clear_packet_loss":
		clearPacketLoss()
		clearLatency()
		log.Println("SUCCESS: packet loss rule removed!")

	case "add_latency", "inject_latency":
		clearLatency()
		exec.Command("sh", "-c", "IFACE=$(ip route show default | awk '{print $5}' | head -n1); [ -n \"$IFACE\" ] && tc qdisc add dev $IFACE root netem delay 100ms").Run()
		log.Println("SUCCESS: +100ms network delay injected via tc netem!")

	case "clear_latency":
		clearLatency()
		log.Println("SUCCESS: latency delay rule removed!")

	case "add_jitter":
		clearLatency()
		exec.Command("sh", "-c", "IFACE=$(ip route show default | awk '{print $5}' | head -n1); [ -n \"$IFACE\" ] && tc qdisc add dev $IFACE root netem delay 100ms 25ms").Run()
		log.Println("SUCCESS: Jitter (100ms ±25ms) injected!")

	case "clear_jitter":
		clearLatency()
		log.Println("SUCCESS: Jitter rule removed!")

	case "corrupt_packets":
		clearLatency()
		exec.Command("sh", "-c", "IFACE=$(ip route show default | awk '{print $5}' | head -n1); [ -n \"$IFACE\" ] && tc qdisc add dev $IFACE root netem corrupt 5%").Run()
		log.Println("SUCCESS: 5% packet corruption injected!")

	case "clear_corruption":
		clearLatency()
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
		log.Printf("SUCCESS: Bandwidth throttled to %d kbps (burst: %d kbit) via tc tbf!\n", rate, burst)

	case "clear_throttle":
		clearLatency()
		log.Println("SUCCESS: Bandwidth throttling rule removed!")

	case "duplicate_packets":
		clearLatency()
		pct := cmd.DuplicatePct
		if pct <= 0 {
			pct = 10
		}
		// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
		exec.Command("sh", "-c", fmt.Sprintf("IFACE=$(ip route show default | awk '{print $5}' | head -n1); [ -n \"$IFACE\" ] && tc qdisc add dev $IFACE root netem duplicate %d%% reorder 25%% 50%%", pct)).Run()
		log.Printf("SUCCESS: %d%% packet duplication and reordering injected via tc netem!\n", pct)

	case "clear_duplication":
		clearLatency()
		log.Println("SUCCESS: Packet duplication rule removed!")

	case "inject_dns_failure":
		clearDNS()
		if cmd.DNSMode == "delay" {
			delay := cmd.DNSDelayMs
			if delay <= 0 {
				delay = 2000
			}
			// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
			exec.Command("sh", "-c", fmt.Sprintf("IFACE=$(ip route show default | awk '{print $5}' | head -n1); [ -n \"$IFACE\" ] && tc qdisc add dev $IFACE root handle 1: prio && tc qdisc add dev $IFACE parent 1:3 netem delay %dms && tc filter add dev $IFACE protocol ip parent 1:0 prio 3 u32 match ip dport 53 0xffff flowid 1:3", delay)).Run()
			log.Printf("SUCCESS: DNS query delay (%dms) injected on port 53!\n", delay)
		} else {
			exec.Command("sh", "-c", "iptables -A OUTPUT -p udp --dport 53 -j DROP").Run()
			exec.Command("sh", "-c", "iptables -A OUTPUT -p tcp --dport 53 -j DROP").Run()
			log.Println("SUCCESS: DNS resolution blocked (UDP/TCP port 53 dropped)!")
		}

	case "clear_dns_failure", "clear_dns":
		clearDNS()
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

	case "restore_traffic":
		clearChaos()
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

		log.Printf("Executing flap_bgp_route on neighbor [%s] (AS %d): %d flaps, interval=%v\n", peer, asn, count, interval)

		go func() {
			target := getCurrentTarget()
			metricsChan := network.FlapBGPNeighbor(asn, peer, interval, count, target)
			for metric := range metricsChan {
				log.Printf("Flap cycle #%d result: Peer=%s, Convergence=%dms\n", metric.FlapIteration, metric.PeerIP, metric.ConvergenceMs)
				bgpMutex.Lock()
				totalFlapCount++
				lastConvergenceMs = int(metric.ConvergenceMs)
				currentFlaps := totalFlapCount
				bgpMutex.Unlock()

				// Stream immediate convergence telemetry to C2 server (<1s)
				select {
				case immediateTelemetryChan <- protocol.TelemetryFrame{
					AgentID:       getEnv("AGENT_NAME", "active-node"),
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
	if val := os.Getenv(key); val != "" {
		return val
	}
	return fallback
}

func loadConfig(filePath string) (*AgentConfig, error) {
	cfg := &AgentConfig{
		AgentName: getEnv("AGENT_NAME", "active-node"),
		Targets:   []string{getEnv("TARGET_IP", "8.8.8.8")},
		BGPASN:    65001,
		BGPPeer:   "10.10.10.12",
	}

	data, err := os.ReadFile(filePath)
	if err != nil {
		return cfg, err
	}

	if err := yaml.Unmarshal(data, cfg); err != nil {
		return cfg, fmt.Errorf("failed to parse yaml: %w", err)
	}

	if cfg.AgentName == "" {
		cfg.AgentName = getEnv("AGENT_NAME", "active-node")
	}
	if len(cfg.Targets) == 0 {
		cfg.Targets = []string{getEnv("TARGET_IP", "8.8.8.8")}
	}
	if cfg.BGPASN == 0 {
		cfg.BGPASN = 65001
	}
	if cfg.BGPPeer == "" {
		cfg.BGPPeer = "10.10.10.12"
	}
	if cfg.IP == "" {
		cfg.IP = getEnv("AGENT_IP", "127.0.0.1")
	}
	if cfg.Region == "" {
		cfg.Region = getEnv("AGENT_REGION", "local-node")
	}

	return cfg, nil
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

const agentUserAgent = "HealTest-Agent/1.0"

func main() {
	loadEnv(".env")

	cfg, err := loadConfig("config.yaml")
	if err != nil {
		log.Printf("Notice: could not load config.yaml (%v), using default/env configuration", err)
	} else {
		log.Printf("Loaded configuration: AgentName=%s, Targets=%v, BGP ASN=%d, Peer=%s", cfg.AgentName, cfg.Targets, cfg.BGPASN, cfg.BGPPeer)
	}

	bgpASN = cfg.BGPASN
	bgpPeer = cfg.BGPPeer

	agentID := cfg.AgentName
	c2URL := getEnv("C2_URL", "ws://127.0.0.1:8080/ws/agent")
	apiKey := getEnv("C2_API_KEY", getEnv("API_KEY", "healtest-secure-api-key-2026"))

	// Parse C2 host/port for management-plane iptables protection & TLS posture warning
	c2ControlHost, c2ControlPort = network.ExtractC2HostPort(c2URL)
	parsedC2URL, parseErr := url.Parse(c2URL)
	if parseErr == nil && strings.EqualFold(parsedC2URL.Scheme, "ws") && c2ControlHost != "" &&
		c2ControlHost != "localhost" && c2ControlHost != "127.0.0.1" && c2ControlHost != "::1" {
		log.Printf("[SECURITY WARNING] Connecting over unencrypted WebSocket to non-loopback host %s. Use wss:// with TLS in production.", c2ControlHost)
	}

	// Build WebSocket dialer with optional custom CA certificate bundle (US-37)
	wsDialer := *websocket.DefaultDialer
	if caPath := strings.TrimSpace(os.Getenv("CA_CERT_PATH")); caPath != "" {
		if caPEM, readErr := os.ReadFile(caPath); readErr == nil {
			pool, _ := x509.SystemCertPool()
			if pool == nil {
				pool = x509.NewCertPool()
			}
			if pool.AppendCertsFromPEM(caPEM) {
				wsDialer.TLSClientConfig = &tls.Config{
					MinVersion: tls.VersionTLS12,
					RootCAs:    pool,
				}
				log.Printf("[TLS] Loaded custom CA certificate bundle from %s", caPath)
			}
		} else {
			log.Printf("[TLS] Warning: failed to read CA_CERT_PATH %s: %v", caPath, readErr)
		}
	}

	// GDPR edge-level anonymization (US-35)
	anonymizeLocal := cfg.AnonymizeLocalIP || strings.EqualFold(os.Getenv("ANONYMIZE_LOCAL_IP"), "true")
	if anonymizeLocal {
		cfg.IP = ""
	}

	if cfg.ProbeType != "" {
		setCurrentProbeConfig(cfg.ProbeType, cfg.ProbePort)
	}

	if len(cfg.Targets) > 0 {
		setConfiguredTargets(cfg.Targets)
		setCurrentTarget(cfg.Targets[0])
	} else {
		defaultTarget := getEnv("TARGET_IP", "8.8.8.8")
		setConfiguredTargets([]string{defaultTarget})
		setCurrentTarget(defaultTarget)
	}

	prober := mesh.NewProber(agentID, 2*time.Second)
	meshTelemetryChan := make(chan protocol.MeshTelemetryMessage, 20)
	proberCtx, proberCancel := context.WithCancel(context.Background())
	defer proberCancel()
	go prober.Start(proberCtx, meshTelemetryChan)

	for {
		log.Printf("[%s] Connecting to C2 Server at %s...", agentID, c2URL)
		headers := http.Header{}
		headers.Set("User-Agent", agentUserAgent)
		if apiKey != "" {
			headers.Set("Authorization", "Bearer "+apiKey)
			headers.Set("X-API-Key", apiKey)
		}
		conn, _, err := wsDialer.Dial(c2URL, headers)
		if err != nil {
			log.Printf("[%s] Connection failed: %v. Retrying in 3s...", agentID, err)
			time.Sleep(3 * time.Second)
			continue
		}

		log.Printf("[%s] Connected successfully to C2 Server!", agentID)

		// Send Registration JSON message immediately upon connecting
		regMsg := protocol.AgentHello{
			Type:            protocol.FrameRegistration,
			ProtocolVersion: protocol.CurrentProtocolVersion,
			AgentID:         agentID,
			AgentName:       agentID,
			Targets:         cfg.Targets,
			IP:              cfg.IP,
			Port:            cfg.Port,
			Region:          cfg.Region,
		}
		if regBytes, err := json.Marshal(regMsg); err == nil {
			if err := conn.WriteMessage(websocket.TextMessage, regBytes); err != nil {
				log.Printf("[%s] Failed to send registration message: %v", agentID, err)
			} else {
				log.Printf("[%s] Sent registration message (protocol %s) with targets: %v (Region: %s)", agentID, regMsg.ProtocolVersion, cfg.Targets, cfg.Region)
			}
		}

		done := make(chan struct{})

		// Goroutine to listen for incoming chaos commands & mesh updates
		go func(c *websocket.Conn) {
			defer close(done)
			for {
				_, message, err := c.ReadMessage()
				if err != nil {
					log.Printf("[%s] C2 connection lost: %v", agentID, err)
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
					executeChaos(cmd)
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
			case <-done:
				connected = false

			case meshPayload := <-meshTelemetryChan:
				jsonData, _ := json.Marshal(meshPayload)
				if err := conn.WriteMessage(websocket.TextMessage, jsonData); err != nil {
					log.Printf("[%s] Failed to send mesh telemetry: %v", agentID, err)
					connected = false
					break
				}

			case immediatePayload := <-immediateTelemetryChan:
				jsonData, _ := json.Marshal(immediatePayload)
				if err := conn.WriteMessage(websocket.TextMessage, jsonData); err != nil {
					log.Printf("[%s] Failed to send immediate telemetry: %v", agentID, err)
					connected = false
					break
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

				probeCtx, probeCancel := context.WithTimeout(context.Background(), 3*time.Second)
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

				// Trigger background hop-by-hop path trace whenever BGP next-hop changes (US-42)
				if activeNextHop != "" && activeNextHop != prevNextHop {
					bgpMutex.Lock()
					lastRecordedNextHop = activeNextHop
					bgpMutex.Unlock()
					go func(tgt string) {
						tCtx, tCancel := context.WithTimeout(context.Background(), 6*time.Second)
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
				if err := conn.WriteMessage(websocket.TextMessage, jsonData); err != nil {
					log.Printf("[%s] Failed to send telemetry: %v", agentID, err)
					connected = false
					break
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
					if err := conn.WriteMessage(websocket.TextMessage, secBytes); err != nil {
						log.Printf("[%s] Failed to send telemetry for %s: %v", agentID, secTarget, err)
						connected = false
						break
					}
				}
			}
		}

		ticker.Stop()
		conn.Close()
		log.Printf("[%s] Disconnected. Reconnecting in 3s...", agentID)
		time.Sleep(3 * time.Second)
	}
}
