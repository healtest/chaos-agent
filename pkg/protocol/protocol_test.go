package protocol

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

func TestAgentHello_RoundTripAndLegacyCompat(t *testing.T) {
	hello := AgentHello{
		Type:            FrameRegistration,
		ProtocolVersion: CurrentProtocolVersion,
		AgentID:         "edge-eu-1",
		AgentName:       "edge-eu-1",
		Targets:         []string{"8.8.8.8", "1.1.1.1"},
		IP:              "10.0.0.5",
		Port:            9000,
		Region:          "eu-west-1",
		Capabilities:    []string{"icmp", "tcp", "http", "dns", "bgp"},
	}

	raw, err := json.Marshal(hello)
	if err != nil {
		t.Fatalf("marshal AgentHello: %v", err)
	}

	var keys map[string]any
	if err := json.Unmarshal(raw, &keys); err != nil {
		t.Fatalf("unmarshal keys: %v", err)
	}
	if keys["type"] != FrameRegistration {
		t.Errorf("expected type=%q, got %v", FrameRegistration, keys["type"])
	}
	if keys["protocol_version"] != "1.0" {
		t.Errorf("expected protocol_version=%q, got %v", "1.0", keys["protocol_version"])
	}
	for _, required := range []string{"agent_id", "agent_name", "targets", "ip", "port", "region", "capabilities"} {
		if _, ok := keys[required]; !ok {
			t.Errorf("missing expected JSON key %q in %s", required, string(raw))
		}
	}

	// Verify transition alias RegistrationMessage decodes identically.
	var decoded RegistrationMessage
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal RegistrationMessage: %v", err)
	}
	if !reflect.DeepEqual(hello, decoded) {
		t.Errorf("round-trip mismatch:\n got: %+v\nwant: %+v", decoded, hello)
	}

	// Verify legacy v0 payload without protocol_version or capabilities decodes cleanly.
	legacyJSON := `{"type":"registration","agent_id":"old-agent","agent_name":"old-agent","targets":["8.8.8.8"]}`
	var legacy AgentHello
	if err := json.Unmarshal([]byte(legacyJSON), &legacy); err != nil {
		t.Fatalf("unmarshal legacy AgentHello: %v", err)
	}
	if legacy.ProtocolVersion != "" {
		t.Errorf("expected empty legacy ProtocolVersion, got %q", legacy.ProtocolVersion)
	}
	if err := ValidateProtocolVersion(legacy.ProtocolVersion); err != nil {
		t.Errorf("legacy empty protocol version should be valid: %v", err)
	}
}

func TestFaultCommand_RoundTripAndAlias(t *testing.T) {
	cmd := FaultCommand{
		CommandID:    "cmd-123",
		Target:       "edge-eu-1",
		Action:       "inject_dns_failure",
		TargetIP:     "8.8.8.8",
		ASN:          65001,
		Count:        3,
		Interval:     5,
		RateKbps:     1024,
		DuplicatePct: 10,
		DNSMode:      "delay",
		DNSDelayMs:   250,
		ProbeType:    "http",
		ProbePort:    443,
		DurationSec:  15,
	}

	raw, err := json.Marshal(cmd)
	if err != nil {
		t.Fatalf("marshal FaultCommand: %v", err)
	}

	var keys map[string]any
	if err := json.Unmarshal(raw, &keys); err != nil {
		t.Fatalf("unmarshal keys: %v", err)
	}
	expectedKeys := []string{
		"command_id", "target", "action", "target_ip", "asn", "count",
		"interval", "rate_kbps", "duplicate_pct", "dns_mode", "dns_delay_ms",
		"probe_type", "probe_port", "duration_sec",
	}
	for _, k := range expectedKeys {
		if _, ok := keys[k]; !ok {
			t.Errorf("missing expected JSON key %q in %s", k, string(raw))
		}
	}

	var decoded ChaosCommand
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal ChaosCommand: %v", err)
	}
	if !reflect.DeepEqual(cmd, decoded) {
		t.Errorf("round-trip mismatch:\n got: %+v\nwant: %+v", decoded, cmd)
	}
}

func TestTelemetryFrame_LegacyC2KeyContract(t *testing.T) {
	frame := TelemetryFrame{
		AgentID:       "active-node-1",
		TargetIP:      "8.8.8.8",
		Status:        "UP",
		Latency:       "12.4ms",
		ActivePeers:   2,
		ActiveNextHop: "10.10.10.12",
		ActivePath:    "Path A (router-2 Primary)",
		ConvergenceMs: 310,
		FlapCount:     1,
		ProbeType:     "http",
		ProbePort:     443,
		HTTPStatus:    200,
		DNSMs:         1.2,
		TCPMs:         3.4,
		TLSMs:         5.6,
		PathHopsJSON:  `[{"hop_index":1,"ip":"10.10.10.12","rtt_ms":1.2,"loss_pct":0}]`,
	}

	raw, err := json.Marshal(frame)
	if err != nil {
		t.Fatalf("marshal TelemetryFrame: %v", err)
	}

	var keys map[string]any
	if err := json.Unmarshal(raw, &keys); err != nil {
		t.Fatalf("unmarshal keys: %v", err)
	}
	expectedKeys := []string{
		"AgentID", "TargetIP", "Status", "Latency", "ActivePeers",
		"ActiveNextHop", "ActivePath", "convergence_ms", "flap_count",
		"probe_type", "probe_port", "http_status", "dns_ms", "tcp_ms",
		"tls_ms", "path_hops_json",
	}
	for _, k := range expectedKeys {
		if _, ok := keys[k]; !ok {
			t.Errorf("missing expected C2 JSON key %q in %s", k, string(raw))
		}
	}

	var decoded TelemetryFrame
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal TelemetryFrame: %v", err)
	}
	if !reflect.DeepEqual(frame, decoded) {
		t.Errorf("round-trip mismatch:\n got: %+v\nwant: %+v", decoded, frame)
	}
}

func TestProbeResultAndPathHop_RoundTrip(t *testing.T) {
	res := ProbeResult{
		ProbeType:  "http",
		ProbePort:  443,
		Status:     "UP",
		LatencyMs:  14.2,
		LatencyStr: "14.2ms",
		HTTPStatus: 200,
		DNSMs:      1.5,
		TCPMs:      4.1,
		TLSMs:      6.3,
		DNSAnswers: []string{"93.184.216.34"},
	}
	rawRes, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("marshal ProbeResult: %v", err)
	}
	var decodedRes ProbeResult
	if err := json.Unmarshal(rawRes, &decodedRes); err != nil {
		t.Fatalf("unmarshal ProbeResult: %v", err)
	}
	if !reflect.DeepEqual(res, decodedRes) {
		t.Errorf("ProbeResult mismatch: got %+v, want %+v", decodedRes, res)
	}

	hop := PathHop{HopIndex: 2, IP: "192.0.2.1", RTTMs: 8.5, LossPct: 0}
	rawHop, err := json.Marshal(hop)
	if err != nil {
		t.Fatalf("marshal PathHop: %v", err)
	}
	var decodedHop PathHop
	if err := json.Unmarshal(rawHop, &decodedHop); err != nil {
		t.Fatalf("unmarshal PathHop: %v", err)
	}
	if !reflect.DeepEqual(hop, decodedHop) {
		t.Errorf("PathHop mismatch: got %+v, want %+v", decodedHop, hop)
	}
}

func TestRollbackAck_Framing(t *testing.T) {
	ts := time.Date(2026, 12, 27, 21, 0, 0, 0, time.UTC)
	ack := RollbackAck{
		Type:           FrameRollbackAck,
		AgentID:        "edge-1",
		CommandID:      "cmd-99",
		Reason:         "safety_fuse_expired",
		ClearedActions: []string{"drop_all_traffic", "inject_latency"},
		Success:        false,
		Error:          "tc cleanup warning",
		Timestamp:      ts,
	}

	raw, err := json.Marshal(ack)
	if err != nil {
		t.Fatalf("marshal RollbackAck: %v", err)
	}

	var keys map[string]any
	if err := json.Unmarshal(raw, &keys); err != nil {
		t.Fatalf("unmarshal keys: %v", err)
	}
	if keys["type"] != FrameRollbackAck {
		t.Errorf("expected type=%q, got %v", FrameRollbackAck, keys["type"])
	}
	if successVal, ok := keys["success"]; !ok || successVal != false {
		t.Errorf("expected explicit success=false on wire, got ok=%v val=%v", ok, successVal)
	}

	var decoded RollbackAck
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal RollbackAck: %v", err)
	}
	if !reflect.DeepEqual(ack, decoded) {
		t.Errorf("RollbackAck mismatch:\n got: %+v\nwant: %+v", decoded, ack)
	}
}

func TestMeshMessages_RoundTrip(t *testing.T) {
	update := MeshUpdateMessage{
		Type: FrameMeshUpdate,
		Peers: []MeshPeer{
			{AgentID: "peer-1", IP: "10.0.0.2", Port: 9001, Region: "us-east-1"},
		},
	}
	rawUpdate, err := json.Marshal(update)
	if err != nil {
		t.Fatalf("marshal MeshUpdateMessage: %v", err)
	}
	var decodedUpdate MeshUpdateMessage
	if err := json.Unmarshal(rawUpdate, &decodedUpdate); err != nil {
		t.Fatalf("unmarshal MeshUpdateMessage: %v", err)
	}
	if !reflect.DeepEqual(update, decodedUpdate) {
		t.Errorf("MeshUpdateMessage mismatch: got %+v, want %+v", decodedUpdate, update)
	}

	ts := time.Date(2026, 12, 27, 21, 5, 0, 0, time.UTC)
	tel := MeshTelemetryMessage{
		Type:        FrameMeshTelemetry,
		SourceAgent: "edge-1",
		Timestamp:   ts,
		MeshProbes: []MeshProbeResult{
			{TargetAgent: "peer-1", LatencyMs: 18.4, PacketLossPct: 0, JitterMs: 1.2},
		},
	}
	rawTel, err := json.Marshal(tel)
	if err != nil {
		t.Fatalf("marshal MeshTelemetryMessage: %v", err)
	}
	var keys map[string]any
	if err := json.Unmarshal(rawTel, &keys); err != nil {
		t.Fatalf("unmarshal mesh telemetry keys: %v", err)
	}
	if keys["type"] != FrameMeshTelemetry {
		t.Errorf("expected type=%q, got %v", FrameMeshTelemetry, keys["type"])
	}
	var decodedTel MeshTelemetryMessage
	if err := json.Unmarshal(rawTel, &decodedTel); err != nil {
		t.Fatalf("unmarshal MeshTelemetryMessage: %v", err)
	}
	if !reflect.DeepEqual(tel, decodedTel) {
		t.Errorf("MeshTelemetryMessage mismatch: got %+v, want %+v", decodedTel, tel)
	}
}

func TestValidateProtocolVersion(t *testing.T) {
	tests := []struct {
		name    string
		version string
		wantErr bool
	}{
		{name: "legacy empty", version: "", wantErr: false},
		{name: "current 1.0", version: CurrentProtocolVersion, wantErr: false},
		{name: "minor 1.1", version: "1.1", wantErr: false},
		{name: "minor 1.25", version: "1.25", wantErr: false},
		{name: "patch 1.0.2", version: "1.0.2", wantErr: false},
		{name: "incompatible major 0", version: "0.9", wantErr: true},
		{name: "incompatible future major 2", version: "2.0", wantErr: true},
		{name: "incompatible major 10", version: "10.0", wantErr: true},
		{name: "missing minor", version: "1", wantErr: true},
		{name: "trailing dot", version: "1.", wantErr: true},
		{name: "leading dot", version: ".1", wantErr: true},
		{name: "empty middle segment", version: "1..0", wantErr: true},
		{name: "too many segments", version: "1.0.0.0", wantErr: true},
		{name: "v prefix rejected", version: "v1.0", wantErr: true},
		{name: "negative major", version: "-1.0", wantErr: true},
		{name: "negative minor", version: "1.-1", wantErr: true},
		{name: "non-numeric minor", version: "1.x", wantErr: true},
		{name: "whitespace padded", version: " 1.0 ", wantErr: true},
		{name: "integer overflow", version: "999999999999999999999999999999.0", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateProtocolVersion(tc.version)
			if (err != nil) != tc.wantErr {
				t.Errorf("ValidateProtocolVersion(%q) err=%v, wantErr=%v", tc.version, err, tc.wantErr)
			}
		})
	}
}

func TestAssertionWireContract_RoundTrip(t *testing.T) {
	setCmd := FaultCommand{
		CommandID:   "cmd-assert-1",
		Target:      "edge-eu-1",
		Action:      ActionSetAssertions,
		ExecutionID: "exec-42",
		Assertions: []AssertionSpec{
			{
				ID:                 "a-http",
				Name:               "API health check",
				ProbeType:          "http",
				Target:             "https://api.example.com/health",
				ProbePort:          443,
				ExpectedHTTPStatus: 200,
				MaxLatencyMs:       150.0,
				Critical:           true,
			},
			{
				ID:                "a-dns",
				Name:              "DNS resolution check",
				ProbeType:         "dns",
				Target:            "example.com",
				ProbePort:         53,
				ExpectedDNSAnswer: "93.184.216.34",
			},
		},
	}

	rawCmd, err := json.Marshal(setCmd)
	if err != nil {
		t.Fatalf("marshal set_assertions FaultCommand: %v", err)
	}
	var cmdKeys map[string]any
	if err := json.Unmarshal(rawCmd, &cmdKeys); err != nil {
		t.Fatalf("unmarshal cmd keys: %v", err)
	}
	if cmdKeys["action"] != ActionSetAssertions {
		t.Errorf("expected action=%q, got %v", ActionSetAssertions, cmdKeys["action"])
	}
	if cmdKeys["execution_id"] != "exec-42" {
		t.Errorf("expected execution_id=%q, got %v", "exec-42", cmdKeys["execution_id"])
	}
	var decodedCmd FaultCommand
	if err := json.Unmarshal(rawCmd, &decodedCmd); err != nil {
		t.Fatalf("unmarshal FaultCommand: %v", err)
	}
	if !reflect.DeepEqual(setCmd, decodedCmd) {
		t.Errorf("set_assertions round-trip mismatch:\n got: %+v\nwant: %+v", decodedCmd, setCmd)
	}

	ts := time.Date(2026, 12, 28, 14, 0, 0, 0, time.UTC)
	frame := AssertionFrame{
		Type:        FrameAssertionResult,
		AgentID:     "edge-eu-1",
		ExecutionID: "exec-42",
		Timestamp:   ts,
		Results: []AssertionResult{
			{
				AssertionID:        "a-http",
				Name:               "API health check",
				Passed:             true,
				Status:             "PASS",
				ObservedLatencyMs:  12.4,
				ObservedHTTPStatus: 200,
				EvaluatedAt:        ts,
			},
			{
				AssertionID:        "a-dns",
				Name:               "DNS resolution check",
				Passed:             false,
				Status:             "FAIL",
				ObservedLatencyMs:  18.1,
				ObservedDNSAnswers: []string{"192.0.2.1"},
				FailureReason:      `DNS answers [192.0.2.1] did not match expected "93.184.216.34"`,
				EvaluatedAt:        ts,
			},
		},
	}

	rawFrame, err := json.Marshal(frame)
	if err != nil {
		t.Fatalf("marshal AssertionFrame: %v", err)
	}
	var frameKeys map[string]any
	if err := json.Unmarshal(rawFrame, &frameKeys); err != nil {
		t.Fatalf("unmarshal frame keys: %v", err)
	}
	if frameKeys["type"] != FrameAssertionResult {
		t.Errorf("expected type=%q, got %v", FrameAssertionResult, frameKeys["type"])
	}
	if frameKeys["execution_id"] != "exec-42" {
		t.Errorf("expected execution_id=%q, got %v", "exec-42", frameKeys["execution_id"])
	}
	var decodedFrame AssertionFrame
	if err := json.Unmarshal(rawFrame, &decodedFrame); err != nil {
		t.Fatalf("unmarshal AssertionFrame: %v", err)
	}
	if !reflect.DeepEqual(frame, decodedFrame) {
		t.Errorf("AssertionFrame round-trip mismatch:\n got: %+v\nwant: %+v", decodedFrame, frame)
	}
}

func TestHostResourceFaultCommands_RoundTrip(t *testing.T) {
	cases := []struct {
		name         string
		cmd          FaultCommand
		expectedKeys []string
	}{
		{
			name: "stress_cpu",
			cmd: FaultCommand{
				CommandID:   "cmd-cpu-1",
				Target:      "edge-eu-1",
				Action:      ActionStressCPU,
				CPUWorkers:  2,
				CPULoadPct:  70,
				DurationSec: 5,
			},
			expectedKeys: []string{"action", "cpu_workers", "cpu_load_pct", "duration_sec"},
		},
		{
			name: "stress_memory",
			cmd: FaultCommand{
				CommandID:   "cmd-mem-1",
				Target:      "edge-eu-1",
				Action:      ActionStressMemory,
				MemoryMB:    256,
				MemoryPct:   50,
				DurationSec: 10,
			},
			expectedKeys: []string{"action", "memory_mb", "memory_pct", "duration_sec"},
		},
		{
			name: "fill_disk",
			cmd: FaultCommand{
				CommandID:   "cmd-fill-1",
				Target:      "edge-eu-1",
				Action:      ActionFillDisk,
				DiskFillMB:  64,
				DurationSec: 5,
			},
			expectedKeys: []string{"action", "disk_fill_mb", "duration_sec"},
		},
		{
			name: "stress_disk_io",
			cmd: FaultCommand{
				CommandID:     "cmd-io-1",
				Target:        "edge-eu-1",
				Action:        ActionStressDiskIO,
				DiskIOWorkers: 2,
				DiskIOBlockKB: 64,
				DurationSec:   10,
			},
			expectedKeys: []string{"action", "disk_io_workers", "disk_io_block_kb", "duration_sec"},
		},
		{
			name: "kill_process",
			cmd: FaultCommand{
				CommandID:   "cmd-kill-1",
				Target:      "edge-eu-1",
				Action:      ActionKillProcess,
				ProcessName: "demo-app",
				Signal:      "SIGTERM",
			},
			expectedKeys: []string{"action", "process_name", "signal"},
		},
		{
			name: "inject_tcp_fault",
			cmd: FaultCommand{
				CommandID:   "cmd-tcp-1",
				Target:      "edge-eu-1",
				Action:      ActionInjectTCPFault,
				TargetIP:    "10.10.10.254",
				TargetPort:  5432,
				TCPMode:     "reset",
				DurationSec: 15,
			},
			expectedKeys: []string{"action", "target_ip", "target_port", "tcp_mode", "duration_sec"},
		},
		{
			name: "inject_dns_nxdomain",
			cmd: FaultCommand{
				CommandID:       "cmd-dns-1",
				Target:          "edge-eu-1",
				Action:          "inject_dns_failure",
				DNSMode:         "nxdomain",
				DNSTargetDomain: "api.example.com",
				DurationSec:     15,
			},
			expectedKeys: []string{"action", "dns_mode", "dns_target_domain", "duration_sec"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(tc.cmd)
			if err != nil {
				t.Fatalf("marshal %s: %v", tc.name, err)
			}
			var keys map[string]any
			if err := json.Unmarshal(raw, &keys); err != nil {
				t.Fatalf("unmarshal keys for %s: %v", tc.name, err)
			}
			for _, k := range tc.expectedKeys {
				if _, ok := keys[k]; !ok {
					t.Errorf("missing expected JSON key %q in %s", k, string(raw))
				}
			}
			var decoded FaultCommand
			if err := json.Unmarshal(raw, &decoded); err != nil {
				t.Fatalf("unmarshal %s: %v", tc.name, err)
			}
			if !reflect.DeepEqual(tc.cmd, decoded) {
				t.Errorf("%s round-trip mismatch:\n got: %+v\nwant: %+v", tc.name, decoded, tc.cmd)
			}
		})
	}
}

func TestK8sWireContract_RoundTrip(t *testing.T) {
	pod := K8sPodInfo{
		Cluster:    "staging-k3s",
		Namespace:  "healtest-demo",
		PodName:    "payments-api-7f9b",
		NodeName:   "pi5-worker-1",
		PodIP:      "10.42.0.18",
		Phase:      "Running",
		Labels:     map[string]string{"app": "payments-api", "tier": "backend"},
		Containers: []string{"api", "sidecar"},
	}

	hello := AgentHello{
		Type:            FrameRegistration,
		ProtocolVersion: CurrentProtocolVersion,
		AgentID:         "k8s-node-1",
		AgentName:       "k8s-node-1",
		Targets:         []string{"8.8.8.8"},
		AgentMode:       AgentModeKubernetes,
		K8sInventory:    []K8sPodInfo{pod},
	}
	rawHello, err := json.Marshal(hello)
	if err != nil {
		t.Fatalf("marshal AgentHello with k8s fields: %v", err)
	}
	var helloKeys map[string]any
	if err := json.Unmarshal(rawHello, &helloKeys); err != nil {
		t.Fatalf("unmarshal hello keys: %v", err)
	}
	if helloKeys["agent_mode"] != AgentModeKubernetes {
		t.Errorf("expected agent_mode=%q, got %v", AgentModeKubernetes, helloKeys["agent_mode"])
	}
	if _, ok := helloKeys["k8s_inventory"]; !ok {
		t.Errorf("missing expected JSON key k8s_inventory in %s", string(rawHello))
	}
	var decodedHello AgentHello
	if err := json.Unmarshal(rawHello, &decodedHello); err != nil {
		t.Fatalf("unmarshal AgentHello: %v", err)
	}
	if !reflect.DeepEqual(hello, decodedHello) {
		t.Errorf("AgentHello round-trip mismatch:\n got: %+v\nwant: %+v", decodedHello, hello)
	}

	ts := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	invFrame := K8sInventoryFrame{
		Type:         FrameK8sInventory,
		AgentID:      "k8s-node-1",
		AgentMode:    AgentModeKubernetes,
		Cluster:      "staging-k3s",
		NodeName:     "pi5-worker-1",
		K8sInventory: []K8sPodInfo{pod},
		Timestamp:    ts,
	}
	rawInv, err := json.Marshal(invFrame)
	if err != nil {
		t.Fatalf("marshal K8sInventoryFrame: %v", err)
	}
	var invKeys map[string]any
	if err := json.Unmarshal(rawInv, &invKeys); err != nil {
		t.Fatalf("unmarshal inv keys: %v", err)
	}
	if invKeys["type"] != FrameK8sInventory {
		t.Errorf("expected type=%q, got %v", FrameK8sInventory, invKeys["type"])
	}
	if _, ok := invKeys["k8s_inventory"]; !ok {
		t.Errorf("missing k8s_inventory key in %s", string(rawInv))
	}
	var decodedInv K8sInventoryFrame
	if err := json.Unmarshal(rawInv, &decodedInv); err != nil {
		t.Fatalf("unmarshal K8sInventoryFrame: %v", err)
	}
	if !reflect.DeepEqual(invFrame, decodedInv) {
		t.Errorf("K8sInventoryFrame round-trip mismatch:\n got: %+v\nwant: %+v", decodedInv, invFrame)
	}

	cmds := []struct {
		name         string
		cmd          FaultCommand
		expectedKeys []string
	}{
		{
			name: "k8s_pod_kill",
			cmd: FaultCommand{
				CommandID:        "cmd-k8s-kill",
				Target:           "k8s-node-1",
				Action:           ActionK8sPodKill,
				K8sNamespace:     "healtest-demo",
				K8sPodName:       "payments-api-7f9b",
				K8sLabelSelector: "app=payments-api",
			},
			expectedKeys: []string{"action", "k8s_namespace", "k8s_pod_name", "k8s_label_selector"},
		},
		{
			name: "k8s_container_pause",
			cmd: FaultCommand{
				CommandID:        "cmd-k8s-pause",
				Target:           "k8s-node-1",
				Action:           ActionK8sContainerPause,
				K8sNamespace:     "healtest-demo",
				K8sPodName:       "payments-api-7f9b",
				K8sContainerName: "api",
				DurationSec:      15,
			},
			expectedKeys: []string{"action", "k8s_namespace", "k8s_pod_name", "k8s_container_name", "duration_sec"},
		},
		{
			name: "k8s_container_unpause",
			cmd: FaultCommand{
				CommandID:        "cmd-k8s-unpause",
				Target:           "k8s-node-1",
				Action:           ActionK8sContainerUnpause,
				K8sNamespace:     "healtest-demo",
				K8sPodName:       "payments-api-7f9b",
				K8sContainerName: "api",
			},
			expectedKeys: []string{"action", "k8s_namespace", "k8s_pod_name", "k8s_container_name"},
		},
		{
			name: "k8s_pod_netem",
			cmd: FaultCommand{
				CommandID:    "cmd-k8s-netem",
				Target:       "k8s-node-1",
				Action:       ActionK8sPodNetem,
				K8sNamespace: "healtest-demo",
				K8sPodName:   "payments-api-7f9b",
				LatencyMs:    120,
				LossPct:      12.5,
				DurationSec:  15,
			},
			expectedKeys: []string{"action", "k8s_namespace", "k8s_pod_name", "latency_ms", "loss_pct", "duration_sec"},
		},
		{
			name: "k8s_clear_pod_netem",
			cmd: FaultCommand{
				CommandID:    "cmd-k8s-clear-netem",
				Target:       "k8s-node-1",
				Action:       ActionK8sClearPodNetem,
				K8sNamespace: "healtest-demo",
				K8sPodName:   "payments-api-7f9b",
			},
			expectedKeys: []string{"action", "k8s_namespace", "k8s_pod_name"},
		},
	}

	for _, tc := range cmds {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(tc.cmd)
			if err != nil {
				t.Fatalf("marshal %s: %v", tc.name, err)
			}
			var keys map[string]any
			if err := json.Unmarshal(raw, &keys); err != nil {
				t.Fatalf("unmarshal keys for %s: %v", tc.name, err)
			}
			for _, k := range tc.expectedKeys {
				if _, ok := keys[k]; !ok {
					t.Errorf("missing expected JSON key %q in %s", k, string(raw))
				}
			}
			var decoded FaultCommand
			if err := json.Unmarshal(raw, &decoded); err != nil {
				t.Fatalf("unmarshal %s: %v", tc.name, err)
			}
			if !reflect.DeepEqual(tc.cmd, decoded) {
				t.Errorf("%s round-trip mismatch:\n got: %+v\nwant: %+v", tc.name, decoded, tc.cmd)
			}
		})
	}
}
