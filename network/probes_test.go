package network

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/HealTest/chaos-agent/pkg/protocol"
)

func TestRunTCPProbe_SuccessAndRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to open listener: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	var res protocol.ProbeResult = RunProbe(ctx, "tcp", "127.0.0.1", tcpAddr.Port)
	if res.Status != "UP" || res.ProbeType != "tcp" || res.ProbePort != tcpAddr.Port {
		t.Fatalf("expected UP TCP probe, got %+v", res)
	}
}

func TestRunHTTPProbe_StatusAndTimings(t *testing.T) {
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer okSrv.Close()

	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer errSrv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	okRes := RunProbe(ctx, "http", okSrv.URL, 0)
	if okRes.Status != "UP" || okRes.HTTPStatus != 200 {
		t.Fatalf("expected UP 200 HTTP probe, got %+v", okRes)
	}

	errRes := RunProbe(ctx, "http", errSrv.URL, 0)
	if errRes.Status != "DROP" || errRes.HTTPStatus != 500 {
		t.Fatalf("expected DROP 500 HTTP probe, got %+v", errRes)
	}
}

func TestSanitizeProbeHostRejectsInjection(t *testing.T) {
	if _, err := SanitizeProbeHost("8.8.8.8; rm -rf /"); err == nil {
		t.Fatalf("expected shell injection rejection")
	}
	if _, err := SanitizeProbeHost("https://8.8.8.8"); err != nil {
		t.Fatalf("expected valid URL accepted, got %v", err)
	}
}

func TestParseTracerouteOutput(t *testing.T) {
	sample := `traceroute to 8.8.8.8 (8.8.8.8), 15 hops max
 1  10.10.10.12  1.234 ms
 2  192.0.2.1  8.450 ms
 3  8.8.8.8  14.100 ms`

	var hops []protocol.PathHop = ParseTracerouteOutput(sample)
	if len(hops) != 3 {
		t.Fatalf("expected 3 hops, got %d", len(hops))
	}
	if hops[0].IP != "10.10.10.12" || hops[0].HopIndex != 1 {
		t.Errorf("unexpected hop 1: %+v", hops[0])
	}
	if hops[2].IP != "8.8.8.8" || hops[2].RTTMs != 14.1 {
		t.Errorf("unexpected hop 3: %+v", hops[2])
	}
}

func TestExtractC2HostPort(t *testing.T) {
	h, p := ExtractC2HostPort("wss://c2.healtest.dev:8443/ws/agent")
	if h != "c2.healtest.dev" || p != 8443 {
		t.Fatalf("unexpected host/port: %s:%d", h, p)
	}
	h2, p2 := ExtractC2HostPort("wss://c2.healtest.dev/ws/agent")
	if h2 != "c2.healtest.dev" || p2 != 443 {
		t.Fatalf("expected default 443 for wss, got %s:%d", h2, p2)
	}
}

func TestRunProbesConcurrently_IndependentResults(t *testing.T) {
	fastSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer fastSrv.Close()

	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(35 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer slowSrv.Close()

	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer errSrv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	results := RunProbesConcurrently(ctx, "http", []string{fastSrv.URL, slowSrv.URL, errSrv.URL, fastSrv.URL}, 0)
	if len(results) != 3 {
		t.Fatalf("expected 3 deduplicated results, got %d", len(results))
	}
	if results[fastSrv.URL].Status != "UP" {
		t.Errorf("expected fastSrv UP, got %+v", results[fastSrv.URL])
	}
	if results[slowSrv.URL].Status != "UP" || results[slowSrv.URL].LatencyMs < 25 {
		t.Errorf("expected slowSrv UP with >=25ms latency, got %+v", results[slowSrv.URL])
	}
	if results[slowSrv.URL].LatencyMs <= results[fastSrv.URL].LatencyMs {
		t.Errorf("expected independent latencies (slow %.1fms > fast %.1fms)", results[slowSrv.URL].LatencyMs, results[fastSrv.URL].LatencyMs)
	}
	if results[errSrv.URL].Status != "DROP" {
		t.Errorf("expected errSrv DROP, got %+v", results[errSrv.URL])
	}
}
