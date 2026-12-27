package mesh

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/HealTest/chaos-agent/pkg/protocol"
)

func TestProber_UpdatePeers(t *testing.T) {
	prober := NewProber("agent-alpha", 2*time.Second)

	peers := []protocol.MeshPeer{
		{AgentID: "agent-alpha", IP: "10.0.0.1"}, // self, should be filtered
		{AgentID: "agent-beta", IP: "10.0.0.2", Region: "us-east-1"},
		{AgentID: "agent-gamma", IP: "10.0.0.3", Region: "eu-west-1"},
	}

	prober.UpdatePeers(peers)
	activePeers := prober.GetPeers()

	if len(activePeers) != 2 {
		t.Fatalf("expected 2 peers after filtering self, got %d", len(activePeers))
	}

	foundBeta := false
	for _, p := range activePeers {
		if p.AgentID == "agent-beta" {
			foundBeta = true
		}
	}
	if !foundBeta {
		t.Errorf("expected to find agent-beta in active peers")
	}
}

func TestProber_ProbePeer_TCP(t *testing.T) {
	// Spin up a mock TCP listener
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen on TCP: %v", err)
	}
	defer ln.Close()

	// Accept connections in background
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()

	_, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("failed to split host port: %v", err)
	}
	port, _ := strconv.Atoi(portStr)

	prober := NewProber("agent-source", 1*time.Second)
	target := protocol.MeshPeer{
		AgentID: "agent-target",
		IP:      "127.0.0.1",
		Port:    port,
	}

	res := prober.ProbePeer(target)
	if res.TargetAgent != "agent-target" {
		t.Errorf("expected target agent-target, got %s", res.TargetAgent)
	}
	if res.PacketLossPct != 0 {
		t.Errorf("expected 0 packet loss for open TCP port, got %f", res.PacketLossPct)
	}
	if res.LatencyMs < 0 {
		t.Errorf("expected positive latency, got %f", res.LatencyMs)
	}
}

func TestProber_RunProbingCycle_Scale10(t *testing.T) {
	prober := NewProber("agent-node-0", 1*time.Second)

	// Create 10 mock peer nodes
	peers := make([]protocol.MeshPeer, 10)
	for i := 0; i < 10; i++ {
		peers[i] = protocol.MeshPeer{
			AgentID: "agent-node-" + strconv.Itoa(i+1),
			IP:      "127.0.0.1",
			Region:  "region-" + strconv.Itoa(i+1),
		}
	}
	prober.UpdatePeers(peers)

	start := time.Now()
	payload := prober.RunProbingCycle()
	duration := time.Since(start)

	if payload.Type != protocol.FrameMeshTelemetry {
		t.Errorf("expected type %s, got %s", protocol.FrameMeshTelemetry, payload.Type)
	}
	if len(payload.MeshProbes) != 10 {
		t.Fatalf("expected 10 probe results, got %d", len(payload.MeshProbes))
	}
	if duration > 3*time.Second {
		t.Errorf("expected concurrent probing to complete under 3s, took %v", duration)
	}
}

func TestProber_StartAndCancel(t *testing.T) {
	prober := NewProber("agent-test", 50*time.Millisecond)
	prober.UpdatePeers([]protocol.MeshPeer{
		{AgentID: "peer-1", IP: "127.0.0.1"},
	})

	ctx, cancel := context.WithCancel(context.Background())
	outChan := make(chan protocol.MeshTelemetryMessage, 10)

	go prober.Start(ctx, outChan)

	// Wait for at least one payload
	select {
	case payload := <-outChan:
		if payload.SourceAgent != "agent-test" {
			t.Errorf("expected source agent-test, got %s", payload.SourceAgent)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("timed out waiting for mesh telemetry payload")
	}

	cancel()
	// Ensure goroutine terminates without panic
	time.Sleep(100 * time.Millisecond)
}
