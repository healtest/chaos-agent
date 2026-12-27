package network

import (
	"strings"
	"testing"
	"time"
)

func TestParseActiveBGPPeers(t *testing.T) {
	// Sample JSON output from "show ip bgp summary json"
	sampleJSON := []byte(`{
		"routerId": "10.10.10.1",
		"as": 65001,
		"ipv4Unicast": {
			"peers": {
				"10.10.10.12": {
					"remoteAs": 65002,
					"state": "Established"
				},
				"10.10.10.13": {
					"remoteAs": 65003,
					"state": "Established"
				}
			}
		}
	}`)

	count := ParseActiveBGPPeers(sampleJSON)
	if count != 2 {
		t.Fatalf("expected 2 active peers, got %d", count)
	}

	downJSON := []byte(`{
		"ipv4Unicast": {
			"peers": {
				"10.10.10.12": {
					"state": "Active"
				},
				"10.10.10.13": {
					"state": "Idle"
				}
			}
		}
	}`)

	countDown := ParseActiveBGPPeers(downJSON)
	if countDown != 0 {
		t.Fatalf("expected 0 active peers, got %d", countDown)
	}
}

func TestParseActiveNextHop(t *testing.T) {
	sampleRouteJSON := []byte(`{
		"10.10.10.254/32": [
			{
				"prefix": "10.10.10.254/32",
				"protocol": "bgp",
				"selected": true,
				"nexthops": [
					{
						"ip": "10.10.10.12",
						"interfaceName": "eth1",
						"active": true
					}
				]
			}
		]
	}`)

	ip, iface := ParseActiveNextHop(sampleRouteJSON, "10.10.10.254")
	if ip != "10.10.10.12" || iface != "eth1" {
		t.Fatalf("expected 10.10.10.12 on eth1, got %s on %s", ip, iface)
	}
}

func TestFlapBGPNeighbor_NonBlockingAndTiming(t *testing.T) {
	// Save original runner and restore after test
	originalRunner := VtyshRunner
	defer func() { VtyshRunner = originalRunner }()

	peerUpCalled := false
	var mockRouteTime time.Time

	VtyshRunner = func(commands ...string) (string, error) {
		cmdStr := strings.Join(commands, " ")
		if strings.Contains(cmdStr, "no neighbor") {
			peerUpCalled = true
			mockRouteTime = time.Now().Add(50 * time.Millisecond)
			return "neighbor restored", nil
		}
		if strings.Contains(cmdStr, "show ip route json") {
			if peerUpCalled && time.Now().After(mockRouteTime) {
				return `{
					"10.10.10.254/32": [{
						"nexthops": [{"ip": "10.10.10.12", "interfaceName": "eth1"}]
					}]
				}`, nil
			}
			return `{}`, nil
		}
		return "ok", nil
	}

	start := time.Now()
	// Count=2, small interval for fast test
	metricsChan := FlapBGPNeighbor(65001, "10.10.10.12", 20*time.Millisecond, 2, "10.10.10.254")

	// Ensure function returns immediately without blocking
	if elapsed := time.Since(start); elapsed > 15*time.Millisecond {
		t.Fatalf("FlapBGPNeighbor blocked caller: elapsed %v", elapsed)
	}

	var collected []ConvergenceMetric
	for metric := range metricsChan {
		collected = append(collected, metric)
	}

	if len(collected) != 2 {
		t.Fatalf("expected 2 metrics, got %d", len(collected))
	}

	for _, m := range collected {
		if m.PeerIP != "10.10.10.12" {
			t.Errorf("expected PeerIP 10.10.10.12, got %s", m.PeerIP)
		}
		if m.ConvergenceMs < 0 {
			t.Errorf("expected positive convergence ms, got %d", m.ConvergenceMs)
		}
		if m.Error != "" {
			t.Errorf("unexpected metric error: %s", m.Error)
		}
	}
}
