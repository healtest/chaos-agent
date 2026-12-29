package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/HealTest/chaos-agent/host"
	"github.com/HealTest/chaos-agent/k8s"
	"github.com/HealTest/chaos-agent/network"
	"github.com/HealTest/chaos-agent/pkg/protocol"
	"github.com/HealTest/chaos-agent/safety"
	"syscall"
)

func TestLoadConfigEnvOverridesYAML(t *testing.T) {
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "config.yaml")
	yamlBody := `
agent_name: "baked-node"
targets:
  - "8.8.8.8"
  - "8.8.4.4"
  - "9.9.9.9"
bgp_asn: 65001
bgp_peer: "10.10.10.12"
ip: "10.0.0.5"
region: "eu-west"
probe_type: "icmp"
probe_port: 0
anonymize_local_ip: false
`
	if err := os.WriteFile(cfgFile, []byte(yamlBody), 0o600); err != nil {
		t.Fatalf("write config.yaml: %v", err)
	}

	t.Setenv("AGENT_NAME", "edge-pi5")
	t.Setenv("TARGET_IP", "9.9.9.9")
	t.Setenv("TARGETS", "")
	t.Setenv("BGP_ASN", "65100")
	t.Setenv("BGP_PEER", "10.10.10.13")
	t.Setenv("AGENT_IP", "192.0.2.10")
	t.Setenv("AGENT_REGION", "be-home")
	t.Setenv("PROBE_TYPE", "tcp")
	t.Setenv("PROBE_PORT", "443")
	t.Setenv("ANONYMIZE_LOCAL_IP", "true")
	t.Setenv("ALLOWED_KILL_PROCESSES", "demo-app, worker-1 , demo-app")

	cfg, err := loadConfig(cfgFile)
	if err != nil {
		t.Fatalf("loadConfig returned unexpected error: %v", err)
	}

	if cfg.AgentName != "edge-pi5" {
		t.Fatalf("expected AGENT_NAME override edge-pi5, got %q", cfg.AgentName)
	}
	if len(cfg.Targets) != 3 || cfg.Targets[0] != "9.9.9.9" {
		t.Fatalf("expected TARGET_IP 9.9.9.9 promoted to primary with dedupe, got %v", cfg.Targets)
	}
	if cfg.BGPASN != 65100 {
		t.Fatalf("expected BGP_ASN 65100, got %d", cfg.BGPASN)
	}
	if cfg.BGPPeer != "10.10.10.13" {
		t.Fatalf("expected BGP_PEER 10.10.10.13, got %q", cfg.BGPPeer)
	}
	if cfg.IP != "192.0.2.10" {
		t.Fatalf("expected AGENT_IP 192.0.2.10, got %q", cfg.IP)
	}
	if cfg.Region != "be-home" {
		t.Fatalf("expected AGENT_REGION be-home, got %q", cfg.Region)
	}
	if cfg.ProbeType != "tcp" || cfg.ProbePort != 443 {
		t.Fatalf("expected tcp:443, got %s:%d", cfg.ProbeType, cfg.ProbePort)
	}
	if !cfg.AnonymizeLocalIP {
		t.Fatal("expected ANONYMIZE_LOCAL_IP=true to override YAML false")
	}
	if len(cfg.AllowedKillProcesses) != 2 || cfg.AllowedKillProcesses[0] != "demo-app" || cfg.AllowedKillProcesses[1] != "worker-1" {
		t.Fatalf("expected ALLOWED_KILL_PROCESSES [demo-app worker-1], got %v", cfg.AllowedKillProcesses)
	}
}

func TestLoadConfigTargetsListEnv(t *testing.T) {
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgFile, []byte("agent_name: baked\ntargets:\n  - 8.8.8.8\n"), 0o600); err != nil {
		t.Fatalf("write config.yaml: %v", err)
	}

	t.Setenv("TARGETS", " 1.1.1.1 , 9.9.9.9 , 1.1.1.1 ")
	t.Setenv("TARGET_IP", "")

	cfg, err := loadConfig(cfgFile)
	if err != nil {
		t.Fatalf("loadConfig error: %v", err)
	}
	if len(cfg.Targets) != 2 || cfg.Targets[0] != "1.1.1.1" || cfg.Targets[1] != "9.9.9.9" {
		t.Fatalf("expected deduplicated TARGETS [1.1.1.1 9.9.9.9], got %v", cfg.Targets)
	}
}

func TestResolveAPIKeyFailsClosedWhenUnset(t *testing.T) {
	t.Setenv("C2_API_KEY", "")
	t.Setenv("HEALTEST_API_KEY", "")
	t.Setenv("API_KEY", "")

	if _, err := resolveAPIKey(); err == nil {
		t.Fatal("expected error when no API key env var is set")
	}

	t.Setenv("HEALTEST_API_KEY", "ht_live_test_token")
	key, err := resolveAPIKey()
	if err != nil || key != "ht_live_test_token" {
		t.Fatalf("expected HEALTEST_API_KEY fallback, got key=%q err=%v", key, err)
	}

	t.Setenv("C2_API_KEY", "c2_primary_token")
	key, err = resolveAPIKey()
	if err != nil || key != "c2_primary_token" {
		t.Fatalf("expected C2_API_KEY precedence, got key=%q err=%v", key, err)
	}
}

func TestValidateC2URLWSSEnforcement(t *testing.T) {
	tests := []struct {
		name            string
		rawURL          string
		allowInsecureWS bool
		wantErr         bool
	}{
		{
			name:            "wss accepted by default",
			rawURL:          "wss://c2.example.com/ws/agent",
			allowInsecureWS: false,
			wantErr:         false,
		},
		{
			name:            "ws rejected by default",
			rawURL:          "ws://c2.example.com/ws/agent",
			allowInsecureWS: false,
			wantErr:         true,
		},
		{
			name:            "loopback ws still rejected unless explicitly opted in",
			rawURL:          "ws://127.0.0.1:8080/ws/agent",
			allowInsecureWS: false,
			wantErr:         true,
		},
		{
			name:            "ws accepted when explicitly opted in",
			rawURL:          "ws://127.0.0.1:8080/ws/agent",
			allowInsecureWS: true,
			wantErr:         false,
		},
		{
			name:            "http scheme rejected",
			rawURL:          "http://127.0.0.1:8080/ws/agent",
			allowInsecureWS: true,
			wantErr:         true,
		},
		{
			name:            "missing host rejected",
			rawURL:          "wss:///ws/agent",
			allowInsecureWS: false,
			wantErr:         true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := validateC2URL(tc.rawURL, tc.allowInsecureWS)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q (allowInsecureWS=%t), got nil", tc.rawURL, tc.allowInsecureWS)
				}
				if strings.HasPrefix(tc.rawURL, "ws://") && !strings.Contains(err.Error(), "wss://") {
					t.Fatalf("expected actionable wss:// hint in error, got: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for %q: %v", tc.rawURL, err)
			}
			if parsed == nil || parsed.Host == "" {
				t.Fatalf("expected parsed URL with host, got %+v", parsed)
			}
		})
	}
}

func TestBuildWebSocketDialerTLSMinVersion(t *testing.T) {
	dialer, err := buildWebSocketDialer("")
	if err != nil {
		t.Fatalf("buildWebSocketDialer empty path failed: %v", err)
	}
	if dialer.TLSClientConfig == nil || dialer.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("expected TLS MinVersion 1.2, got %+v", dialer.TLSClientConfig)
	}

	if _, err := buildWebSocketDialer("/nonexistent/ca.pem"); err == nil {
		t.Fatal("expected error when CA_CERT_PATH does not exist")
	}
}

func TestNextBackoffBoundsAndJitter(t *testing.T) {
	expectedBases := []time.Duration{
		1 * time.Second,
		2 * time.Second,
		4 * time.Second,
		8 * time.Second,
		16 * time.Second,
		30 * time.Second,
		30 * time.Second,
		30 * time.Second,
	}

	for attempt, base := range expectedBases {
		minDelay := time.Duration(float64(base) * 0.8)
		maxDelay := time.Duration(float64(base) * 1.2)
		if maxDelay > backoffCap {
			maxDelay = backoffCap
		}

		low := nextBackoffWithRand(attempt, 0.0)
		mid := nextBackoffWithRand(attempt, 0.5)
		high := nextBackoffWithRand(attempt, 1.0)

		if low != minDelay {
			t.Fatalf("attempt %d: expected min %v, got %v", attempt, minDelay, low)
		}
		if mid != base {
			t.Fatalf("attempt %d: expected mid %v, got %v", attempt, base, mid)
		}
		if high != maxDelay {
			t.Fatalf("attempt %d: expected max %v, got %v", attempt, maxDelay, high)
		}

		// Sample live jittered function to confirm strict bounds
		for i := 0; i < 50; i++ {
			got := nextBackoff(attempt)
			if got < minDelay || got > maxDelay {
				t.Fatalf("attempt %d: nextBackoff()=%v outside [%v, %v]", attempt, got, minDelay, maxDelay)
			}
		}
	}

	// Huge attempt values must never overflow bitshifts
	if got := nextBackoff(100); got < 24*time.Second || got > 30*time.Second {
		t.Fatalf("attempt 100: expected [24s, 30s], got %v", got)
	}
}

func TestWSSessionFlushPendingAcksAndGracefulClose(t *testing.T) {
	receivedAck := make(chan protocol.RollbackAck, 2)
	closeCode := make(chan int, 1)

	upgrader := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		for {
			_, msg, err := c.ReadMessage()
			if err != nil {
				if ce, ok := err.(*websocket.CloseError); ok {
					closeCode <- ce.Code
				}
				return
			}
			var ack protocol.RollbackAck
			if json.Unmarshal(msg, &ack) == nil && ack.Type == protocol.FrameRollbackAck {
				receivedAck <- ack
			}
		}
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial test ws server: %v", err)
	}

	session := &wsSession{}
	fuseMgr := safety.NewSafetyFuseManager(safety.Config{AgentID: "edge-ws-test"})
	fuseMgr.RunStartupCleanup()

	session.Set(conn)
	if err := flushPendingAcks(session, fuseMgr, "edge-ws-test"); err != nil {
		t.Fatalf("flushPendingAcks failed: %v", err)
	}

	select {
	case ack := <-receivedAck:
		if ack.Reason != safety.ReasonStartupOrphanCleanup || ack.AgentID != "edge-ws-test" {
			t.Fatalf("unexpected flushed ack: %+v", ack)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for flushed RollbackAck")
	}

	session.CloseGracefully("agent shutting down")

	select {
	case code := <-closeCode:
		if code != websocket.CloseNormalClosure {
			t.Fatalf("expected CloseNormalClosure (%d), got %d", websocket.CloseNormalClosure, code)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for graceful WebSocket close frame")
	}
}

func TestSteadyStateAssertions_StreamAndClearLifecycle(t *testing.T) {
	t.Cleanup(clearActiveAssertions)

	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer probeSrv.Close()

	receivedFrames := make(chan protocol.AssertionFrame, 4)
	upgrader := websocket.Upgrader{}
	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		for {
			_, msg, readErr := c.ReadMessage()
			if readErr != nil {
				return
			}
			var frame protocol.AssertionFrame
			if json.Unmarshal(msg, &frame) == nil && frame.Type == protocol.FrameAssertionResult {
				receivedFrames <- frame
			}
		}
	}))
	defer wsSrv.Close()

	wsURL := "ws" + strings.TrimPrefix(wsSrv.URL, "http")
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial test ws server: %v", err)
	}
	defer conn.Close()

	session := &wsSession{}
	session.Set(conn)

	ctx := context.Background()
	executeChaos(ctx, protocol.FaultCommand{
		Action:      protocol.ActionSetAssertions,
		ExecutionID: "exec-1",
		Assertions: []protocol.AssertionSpec{
			{
				ID:                 "http-health",
				Name:               "Demo Health",
				ProbeType:          "http",
				Target:             probeSrv.URL,
				ExpectedHTTPStatus: 200,
				MaxLatencyMs:       500,
			},
		},
	}, "edge-assert-test", nil)

	if err := runAndSendAssertions(ctx, session, "edge-assert-test"); err != nil {
		t.Fatalf("runAndSendAssertions failed: %v", err)
	}

	select {
	case frame := <-receivedFrames:
		if frame.Type != protocol.FrameAssertionResult || frame.ExecutionID != "exec-1" || frame.AgentID != "edge-assert-test" {
			t.Fatalf("unexpected AssertionFrame header: %+v", frame)
		}
		if len(frame.Results) != 1 || !frame.Results[0].Passed || frame.Results[0].Status != "PASS" {
			t.Fatalf("unexpected AssertionFrame results: %+v", frame.Results)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for AssertionFrame over WebSocket")
	}

	// Explicit clear_assertions must clear active assertions and suppress further frames.
	executeChaos(ctx, protocol.FaultCommand{Action: protocol.ActionClearAssertions}, "edge-assert-test", nil)
	if execID, specs := getActiveAssertions(); execID != "" || len(specs) != 0 {
		t.Fatalf("expected cleared assertions after clear_assertions, got execID=%q len=%d", execID, len(specs))
	}
	if err := runAndSendAssertions(ctx, session, "edge-assert-test"); err != nil {
		t.Fatalf("runAndSendAssertions after clear returned error: %v", err)
	}

	// Safety-fuse rollback must also clear active assertions automatically.
	fuseMgr := safety.NewSafetyFuseManager(safety.Config{AgentID: "edge-assert-test"})
	fuseMgr.RegisterCleanup("assertions", func() error {
		clearActiveAssertions()
		return nil
	})
	setActiveAssertions("exec-2", []protocol.AssertionSpec{{ID: "a-2", ProbeType: "http", Target: probeSrv.URL}})
	fuseMgr.Arm("inject_latency", "cmd-1", 10)
	fuseMgr.RollbackAll(safety.ReasonFuseExpired)
	if execID, specs := getActiveAssertions(); execID != "" || len(specs) != 0 {
		t.Fatalf("expected cleared assertions after safety-fuse rollback, got execID=%q len=%d", execID, len(specs))
	}
}

func TestHostStressAndDisk_ExecuteChaosAndSafetyFuse(t *testing.T) {
	workDir := filepath.Join(t.TempDir(), "agent-disk-chaos")
	dm, err := host.NewDiskManager(workDir)
	if err != nil {
		t.Fatalf("NewDiskManager: %v", err)
	}
	prevDM := diskMgr
	setDiskManager(dm)
	t.Cleanup(func() {
		_ = stressMgr.StopAll()
		_ = dm.CleanupAll()
		setDiskManager(prevDM)
	})

	// Seed a crash orphan before startup cleanup.
	if err := os.MkdirAll(workDir, 0o750); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	staleFile := filepath.Join(workDir, "healtest-fill-stale.tmp")
	if err := os.WriteFile(staleFile, []byte("orphan"), 0o600); err != nil {
		t.Fatalf("seed stale file: %v", err)
	}

	fuseMgr := safety.NewSafetyFuseManager(safety.Config{
		AgentID:     "edge-host-test",
		DefaultFuse: 10 * time.Second,
	})
	fuseMgr.RegisterCleanup("host_stress", stressMgr.StopAll)
	fuseMgr.RegisterCleanup("host_disk", dm.CleanupAll)

	// Startup orphan cleanup must purge pre-existing healtest-fill-stale.tmp.
	fuseMgr.RunStartupCleanup()
	if _, err := os.Stat(staleFile); !os.IsNotExist(err) {
		t.Fatalf("expected startup cleanup to delete %s, stat err=%v", staleFile, err)
	}

	ctx := context.Background()

	// 1. CPU stress arm & explicit clear.
	executeChaos(ctx, protocol.FaultCommand{
		CommandID:   "cmd-cpu",
		Action:      protocol.ActionStressCPU,
		CPUWorkers:  1,
		CPULoadPct:  30,
		DurationSec: 5,
	}, "edge-host-test", fuseMgr)
	if !fuseMgr.HasActiveFaults() {
		t.Fatal("expected stress_cpu to arm SafetyFuseManager")
	}
	executeChaos(ctx, protocol.FaultCommand{
		CommandID: "cmd-cpu-clear",
		Action:    protocol.ActionClearStressCPU,
	}, "edge-host-test", fuseMgr)
	if fuseMgr.HasActiveFaults() {
		t.Fatalf("expected clear_stress_cpu to clear fuse actions, got %v", fuseMgr.ActiveActions())
	}

	// 2. Invalid memory stress must be rejected without arming the safety fuse.
	executeChaos(ctx, protocol.FaultCommand{
		CommandID: "cmd-mem-bad",
		Action:    protocol.ActionStressMemory,
		MemoryMB:  0,
		MemoryPct: 0,
	}, "edge-host-test", fuseMgr)
	if fuseMgr.HasActiveFaults() {
		t.Fatal("rejected stress_memory must not arm SafetyFuseManager")
	}

	// 3. Valid memory stress + disk fill + disk I/O, rolled back together via SafetyFuseManager.
	executeChaos(ctx, protocol.FaultCommand{
		CommandID:   "cmd-mem",
		Action:      protocol.ActionStressMemory,
		MemoryMB:    8,
		DurationSec: 5,
	}, "edge-host-test", fuseMgr)
	executeChaos(ctx, protocol.FaultCommand{
		CommandID:   "cmd-fill",
		Action:      protocol.ActionFillDisk,
		DiskFillMB:  4,
		DurationSec: 5,
	}, "edge-host-test", fuseMgr)
	executeChaos(ctx, protocol.FaultCommand{
		CommandID:     "cmd-io",
		Action:        protocol.ActionStressDiskIO,
		DiskIOWorkers: 1,
		DiskIOBlockKB: 64,
		DurationSec:   5,
	}, "edge-host-test", fuseMgr)

	// Wait briefly for allocation & writes to materialize.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if stressMgr.AllocatedMemoryBytes() > 0 && dm.FillWrittenBytes() > 0 && dm.IOSyncOps() > 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if stressMgr.AllocatedMemoryBytes() == 0 {
		t.Fatal("expected stress_memory to allocate bytes")
	}
	if dm.FillWrittenBytes() == 0 {
		t.Fatal("expected fill_disk to write temp bytes")
	}
	if dm.IOSyncOps() == 0 {
		t.Fatal("expected stress_disk_io to execute Sync()")
	}

	// Autonomous fuse expiry / rollback must stop all host chaos and delete 100% of temp files.
	fuseMgr.RollbackAll(safety.ReasonFuseExpired)
	if fuseMgr.HasActiveFaults() {
		t.Fatalf("expected no active faults after rollback, got %v", fuseMgr.ActiveActions())
	}
	if stressMgr.AllocatedMemoryBytes() != 0 {
		t.Fatalf("expected 0 allocated memory after rollback, got %d", stressMgr.AllocatedMemoryBytes())
	}
	entries, err := os.ReadDir(workDir)
	if err != nil {
		t.Fatalf("ReadDir(%q): %v", workDir, err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected 0 leftover temp files after rollback, found %d", len(entries))
	}

	// 4. Explicit clear_stress_memory, clear_disk_fill, and clear_disk_io commands clear individually.
	executeChaos(ctx, protocol.FaultCommand{CommandID: "cmd-mem-2", Action: protocol.ActionStressMemory, MemoryMB: 4, DurationSec: 5}, "edge-host-test", fuseMgr)
	executeChaos(ctx, protocol.FaultCommand{CommandID: "cmd-fill-2", Action: protocol.ActionFillDisk, DiskFillMB: 4, DurationSec: 5}, "edge-host-test", fuseMgr)
	executeChaos(ctx, protocol.FaultCommand{CommandID: "cmd-io-2", Action: protocol.ActionStressDiskIO, DiskIOWorkers: 1, DiskIOBlockKB: 64, DurationSec: 5}, "edge-host-test", fuseMgr)

	executeChaos(ctx, protocol.FaultCommand{CommandID: "clr-mem-2", Action: protocol.ActionClearStressMemory}, "edge-host-test", fuseMgr)
	executeChaos(ctx, protocol.FaultCommand{CommandID: "clr-fill-2", Action: protocol.ActionClearDiskFill}, "edge-host-test", fuseMgr)
	executeChaos(ctx, protocol.FaultCommand{CommandID: "clr-io-2", Action: protocol.ActionClearDiskIO}, "edge-host-test", fuseMgr)

	if fuseMgr.HasActiveFaults() {
		t.Fatalf("expected all host faults cleared after explicit clear commands, remaining: %v", fuseMgr.ActiveActions())
	}
	if stressMgr.AllocatedMemoryBytes() != 0 {
		t.Fatalf("expected 0 allocated memory after clear_stress_memory, got %d", stressMgr.AllocatedMemoryBytes())
	}
	entries, err = os.ReadDir(workDir)
	if err != nil {
		t.Fatalf("ReadDir(%q): %v", workDir, err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected 0 leftover temp files after explicit disk clears, found %d", len(entries))
	}
}

type testProcessLister struct {
	procs []host.ProcessInfo
}

func (l testProcessLister) List() ([]host.ProcessInfo, error) {
	return l.procs, nil
}

func TestKillProcessAndL7Faults_ExecuteChaosWiring(t *testing.T) {
	prevAllow := getAllowedKillProcesses()
	prevLister := processLister
	prevSignaler := processSignaler
	prevL7 := getL7Manager()
	prevC2Host := c2ControlHost
	prevC2Port := c2ControlPort

	t.Cleanup(func() {
		setAllowedKillProcesses(prevAllow)
		hostMgrMu.Lock()
		processLister = prevLister
		processSignaler = prevSignaler
		hostMgrMu.Unlock()
		setL7Manager(prevL7)
		c2ControlHost = prevC2Host
		c2ControlPort = prevC2Port
	})

	var killedPIDs []int
	hostMgrMu.Lock()
	processLister = testProcessLister{
		procs: []host.ProcessInfo{
			{PID: 1, Comm: "demo-app", CmdlineBase: "demo-app"},
			{PID: 9001, Comm: "demo-app", CmdlineBase: "demo-app"},
		},
	}
	processSignaler = func(pid int, sig syscall.Signal) error {
		if sig == syscall.SIGTERM {
			killedPIDs = append(killedPIDs, pid)
		}
		return nil
	}
	hostMgrMu.Unlock()

	var acks []protocol.RollbackAck
	fuseMgr := safety.NewSafetyFuseManager(safety.Config{
		AgentID:     "edge-l7-test",
		DefaultFuse: 10 * time.Second,
		SendAck: func(ack protocol.RollbackAck) error {
			acks = append(acks, ack)
			return nil
		},
	})

	// 1. Fail-closed when ALLOWED_KILL_PROCESSES is empty.
	setAllowedKillProcesses(nil)
	executeChaos(context.Background(), protocol.FaultCommand{
		CommandID:   "kill-denied",
		Action:      protocol.ActionKillProcess,
		ProcessName: "demo-app",
		Signal:      "SIGTERM",
	}, "edge-l7-test", fuseMgr)
	if len(killedPIDs) != 0 {
		t.Fatalf("expected 0 signals when allowlist empty, got %v", killedPIDs)
	}
	if len(acks) != 1 || acks[0].Success || acks[0].Reason != "kill_process_denied" {
		t.Fatalf("expected denied status ack, got %+v", acks)
	}

	// 2. Allowlisted process receives SIGTERM and emits success ack.
	setAllowedKillProcesses([]string{"demo-app"})
	executeChaos(context.Background(), protocol.FaultCommand{
		CommandID:   "kill-ok",
		Action:      protocol.ActionKillProcess,
		ProcessName: "demo-app",
		Signal:      "SIGTERM",
	}, "edge-l7-test", fuseMgr)
	if len(killedPIDs) != 1 || killedPIDs[0] != 9001 {
		t.Fatalf("expected only PID 9001 to be signaled, got %v", killedPIDs)
	}
	if len(acks) != 2 || !acks[1].Success {
		t.Fatalf("expected success status ack, got %+v", acks)
	}

	// 3. L7 TCP fault & DNS NXDOMAIN wire cleanly into SafetyFuseManager with mock iptables runner.
	var mockRules []string
	mockRunner := func(name string, args ...string) ([]byte, error) {
		if name == "iptables" && len(args) >= 2 && args[0] == "-A" {
			mockRules = append(mockRules, strings.Join(args, " "))
		}
		if name == "iptables" && len(args) >= 2 && args[0] == "-S" {
			return []byte(strings.Join(mockRules, "\n")), nil
		}
		if name == "iptables" && len(args) >= 2 && args[0] == "-D" {
			mockRules = nil
		}
		return nil, nil
	}
	mgr := network.NewL7FaultManagerWithRunner(mockRunner, nil, nil)
	setL7Manager(mgr)
	fuseMgr.RegisterCleanup("network_l7", mgr.ClearAllL7Faults)

	c2ControlHost = "10.10.10.1"
	c2ControlPort = 8080

	// C2 host:port must be rejected without arming fuse.
	executeChaos(context.Background(), protocol.FaultCommand{
		CommandID:  "tcp-c2-blocked",
		Action:     protocol.ActionInjectTCPFault,
		TargetIP:   "10.10.10.1",
		TargetPort: 8080,
		TCPMode:    "reset",
	}, "edge-l7-test", fuseMgr)
	if fuseMgr.HasActiveFaults() {
		t.Fatal("rejected C2 TCP fault must not arm SafetyFuseManager")
	}

	// Valid Postgres 5432 TCP reset arms fuse and clears cleanly.
	executeChaos(context.Background(), protocol.FaultCommand{
		CommandID:   "tcp-pg",
		Action:      protocol.ActionInjectTCPFault,
		TargetIP:    "10.10.10.254",
		TargetPort:  5432,
		TCPMode:     "reset",
		DurationSec: 10,
	}, "edge-l7-test", fuseMgr)
	if !fuseMgr.HasActiveFaults() {
		t.Fatal("expected valid inject_tcp_fault to arm SafetyFuseManager")
	}
	executeChaos(context.Background(), protocol.FaultCommand{
		CommandID: "tcp-pg-clear",
		Action:    protocol.ActionClearTCPFault,
	}, "edge-l7-test", fuseMgr)
	if fuseMgr.HasActiveFaults() {
		t.Fatalf("expected clear_tcp_fault to clear fuse, remaining=%v", fuseMgr.ActiveActions())
	}

	// DNS NXDOMAIN arms fuse and stops listener cleanly on rollback.
	executeChaos(context.Background(), protocol.FaultCommand{
		CommandID:       "dns-nxd",
		Action:          "inject_dns_failure",
		DNSMode:         "nxdomain",
		DNSTargetDomain: "api.example.com",
		DurationSec:     10,
	}, "edge-l7-test", fuseMgr)
	if mgr.DNSListenPort() == 0 || !fuseMgr.HasActiveFaults() {
		t.Fatalf("expected active DNS NXDOMAIN responder and armed fuse, port=%d", mgr.DNSListenPort())
	}
	fuseMgr.RollbackAll(safety.ReasonFuseExpired)
	if mgr.DNSListenPort() != 0 || fuseMgr.HasActiveFaults() {
		t.Fatalf("expected DNS NXDOMAIN listener stopped on rollback, port=%d", mgr.DNSListenPort())
	}
}

type testK8sPauser struct {
	active map[string]bool
}

func (p *testK8sPauser) Pause(_ context.Context, t k8s.ContainerTarget) error {
	p.active[t.Namespace+"/"+t.PodName+"/"+t.ContainerName] = true
	return nil
}

func (p *testK8sPauser) Unpause(_ context.Context, t k8s.ContainerTarget) error {
	delete(p.active, t.Namespace+"/"+t.PodName+"/"+t.ContainerName)
	return nil
}

type testK8sNetem struct {
	active map[string]k8s.PodNetemSpec
}

func (n *testK8sNetem) Apply(_ context.Context, t k8s.ContainerTarget, spec k8s.PodNetemSpec) error {
	n.active[t.Namespace+"/"+t.PodName] = spec
	return nil
}

func (n *testK8sNetem) Clear(_ context.Context, t k8s.ContainerTarget) error {
	delete(n.active, t.Namespace+"/"+t.PodName)
	return nil
}

func TestResolveAgentModeAndK8sExecuteChaosWiring(t *testing.T) {
	// 1. Default mode is host; invalid AGENT_MODE fails fast.
	t.Setenv("AGENT_MODE", "")
	if mode, err := resolveAgentMode(false); err != nil || mode != protocol.AgentModeHost {
		t.Fatalf("expected default host mode, got mode=%q err=%v", mode, err)
	}
	if mode, err := resolveAgentMode(true); err != nil || mode != protocol.AgentModeKubernetes {
		t.Fatalf("expected --k8s flag to enable kubernetes mode, got mode=%q err=%v", mode, err)
	}
	t.Setenv("AGENT_MODE", "kubernetes")
	if mode, err := resolveAgentMode(false); err != nil || mode != protocol.AgentModeKubernetes {
		t.Fatalf("expected AGENT_MODE=kubernetes, got mode=%q err=%v", mode, err)
	}
	t.Setenv("AGENT_MODE", "invalid-mode")
	if _, err := resolveAgentMode(false); err == nil {
		t.Fatal("expected invalid AGENT_MODE to return error")
	}

	prevKR := getK8sRunner()
	t.Cleanup(func() { setK8sRunner(prevKR) })

	var acks []protocol.RollbackAck
	fuseMgr := safety.NewSafetyFuseManager(safety.Config{
		AgentID:     "k8s-wire-test",
		DefaultFuse: 10 * time.Second,
		SendAck: func(ack protocol.RollbackAck) error {
			acks = append(acks, ack)
			return nil
		},
	})

	// 2. Host mode (k8sRunner == nil) rejects K8s commands without arming the fuse.
	setK8sRunner(nil)
	executeChaos(context.Background(), protocol.FaultCommand{
		CommandID:    "k8s-host-denied",
		Action:       protocol.ActionK8sPodKill,
		K8sNamespace: "healtest-demo",
		K8sPodName:   "api-1",
	}, "k8s-wire-test", fuseMgr)
	if len(acks) != 1 || acks[0].Success {
		t.Fatalf("expected denied ack in host mode, got %+v", acks)
	}

	// 3. Kubernetes mode executes pod kill, pause, netem, and rolls back 100% via SafetyFuseManager.
	fakeClient := fake.NewSimpleClientset(
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "coredns-1"},
			Spec:       corev1.PodSpec{NodeName: "node-1", Containers: []corev1.Container{{Name: "coredns"}}},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "healtest-demo", Name: "api-1"},
			Spec:       corev1.PodSpec{NodeName: "node-1", Containers: []corev1.Container{{Name: "app"}}},
			Status: corev1.PodStatus{
				Phase:             corev1.PodRunning,
				ContainerStatuses: []corev1.ContainerStatus{{Name: "app", ContainerID: "containerd://cid123"}},
			},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "healtest-demo", Name: "kill-me"},
			Spec:       corev1.PodSpec{NodeName: "node-1", Containers: []corev1.Container{{Name: "app"}}},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning},
		},
	)
	pauser := &testK8sPauser{active: make(map[string]bool)}
	netem := &testK8sNetem{active: make(map[string]k8s.PodNetemSpec)}
	kr := k8s.NewRunnerWithExecutors(fakeClient, k8s.Config{
		PodNamespace:      "healtest-system",
		PodName:           "healtest-agent-1",
		NodeName:          "node-1",
		AllowedNamespaces: []string{"healtest-demo"},
	}, pauser, netem)
	setK8sRunner(kr)
	fuseMgr.RegisterCleanup("k8s", kr.CleanupAll)

	ctx := context.Background()

	// kube-system kill is rejected.
	executeChaos(ctx, protocol.FaultCommand{
		CommandID:    "kill-sys",
		Action:       protocol.ActionK8sPodKill,
		K8sNamespace: "kube-system",
		K8sPodName:   "coredns-1",
	}, "k8s-wire-test", fuseMgr)
	if len(acks) != 2 || acks[1].Success {
		t.Fatalf("expected kube-system kill rejection ack, got %+v", acks)
	}

	// Allowed pod kill succeeds.
	executeChaos(ctx, protocol.FaultCommand{
		CommandID:    "kill-demo",
		Action:       protocol.ActionK8sPodKill,
		K8sNamespace: "healtest-demo",
		K8sPodName:   "kill-me",
	}, "k8s-wire-test", fuseMgr)
	if len(acks) != 3 || !acks[2].Success {
		t.Fatalf("expected allowed pod kill success ack, got %+v", acks)
	}

	// Container pause + pod netem arm SafetyFuseManager and roll back completely on fuse expiry / restore_traffic.
	executeChaos(ctx, protocol.FaultCommand{
		CommandID:        "pause-1",
		Action:           protocol.ActionK8sContainerPause,
		K8sNamespace:     "healtest-demo",
		K8sPodName:       "api-1",
		K8sContainerName: "app",
		DurationSec:      15,
	}, "k8s-wire-test", fuseMgr)
	executeChaos(ctx, protocol.FaultCommand{
		CommandID:    "netem-1",
		Action:       protocol.ActionK8sPodNetem,
		K8sNamespace: "healtest-demo",
		K8sPodName:   "api-1",
		LatencyMs:    80,
		LossPct:      5,
		DurationSec:  15,
	}, "k8s-wire-test", fuseMgr)

	if !fuseMgr.HasActiveFaults() || len(pauser.active) != 1 || len(netem.active) != 1 {
		t.Fatalf("expected active pause & netem faults with armed fuse, active=%v paused=%v netem=%v",
			fuseMgr.ActiveActions(), pauser.active, netem.active)
	}

	// Simulate safety-fuse expiry rollback.
	fuseMgr.RollbackAll(safety.ReasonFuseExpired)
	if fuseMgr.HasActiveFaults() || len(pauser.active) != 0 || len(netem.active) != 0 {
		t.Fatalf("expected 100%% K8s rollback on fuse expiry, active=%v paused=%v netem=%v",
			fuseMgr.ActiveActions(), pauser.active, netem.active)
	}
}
