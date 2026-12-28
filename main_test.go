package main

import (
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

	"github.com/HealTest/chaos-agent/pkg/protocol"
	"github.com/HealTest/chaos-agent/safety"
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
