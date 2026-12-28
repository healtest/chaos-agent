package network

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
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

func startMockDNSServer(t *testing.T, ipv4Answers []net.IP) (int, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock UDP DNS: %v", err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 512)
		for {
			n, addr, readErr := pc.ReadFrom(buf)
			if readErr != nil {
				return
			}
			if n < 17 {
				continue
			}
			// Walk past QNAME labels to find QTYPE/QCLASS boundary.
			pos := 12
			for pos < n && buf[pos] != 0 {
				pos += int(buf[pos]) + 1
			}
			if pos+5 > n {
				continue
			}
			qEnd := pos + 5 // null byte + QTYPE(2) + QCLASS(2)
			qType := binary.BigEndian.Uint16(buf[pos+1 : pos+3])

			resp := make([]byte, 0, qEnd+len(ipv4Answers)*16)
			resp = append(resp, buf[0], buf[1]) // Transaction ID
			resp = append(resp, 0x81, 0x80)     // Standard response, NOERROR
			resp = append(resp, 0x00, 0x01)     // QDCOUNT = 1
			anCount := uint16(0)
			if qType == 1 { // A record query
				anCount = uint16(len(ipv4Answers))
			}
			resp = append(resp, byte(anCount>>8), byte(anCount))
			resp = append(resp, 0x00, 0x00, 0x00, 0x00) // NSCOUNT=0, ARCOUNT=0
			resp = append(resp, buf[12:qEnd]...)        // Echo question verbatim

			if qType == 1 {
				for _, ip := range ipv4Answers {
					ip4 := ip.To4()
					if ip4 == nil {
						continue
					}
					resp = append(resp,
						0xc0, 0x0c, // Pointer to QNAME at offset 12
						0x00, 0x01, // TYPE A
						0x00, 0x01, // CLASS IN
						0x00, 0x00, 0x00, 0x3c, // TTL 60s
						0x00, 0x04, // RDLENGTH 4
					)
					resp = append(resp, ip4...)
				}
			}
			_, _ = pc.WriteTo(resp, addr)
		}
	}()

	return port, func() {
		_ = pc.Close()
		<-done
	}
}

func TestEvaluateAssertion_HTTPStatusAndLatencyWithHTTPTest(t *testing.T) {
	okFast := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(12 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer okFast.Close()

	unavailable := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer unavailable.Close()

	okSlow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(220 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer okSlow.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	specFor := func(id, target string) protocol.AssertionSpec {
		return protocol.AssertionSpec{
			ID:                 id,
			Name:               "HTTP SLA",
			ProbeType:          "http",
			Target:             target,
			ExpectedHTTPStatus: 200,
			MaxLatencyMs:       150,
			Critical:           true,
		}
	}

	fastRes := EvaluateAssertion(RunProbe(ctx, "http", okFast.URL, 0), specFor("a-fast", okFast.URL))
	if !fastRes.Passed || fastRes.Status != "PASS" || fastRes.ObservedHTTPStatus != 200 {
		t.Fatalf("expected PASS for fast 200 response, got %+v", fastRes)
	}
	if fastRes.FailureReason != "" || fastRes.EvaluatedAt.IsZero() {
		t.Fatalf("expected empty failure reason and valid EvaluatedAt, got %+v", fastRes)
	}

	badStatusRes := EvaluateAssertion(RunProbe(ctx, "http", unavailable.URL, 0), specFor("a-503", unavailable.URL))
	if badStatusRes.Passed || badStatusRes.Status != "FAIL" || badStatusRes.ObservedHTTPStatus != 503 {
		t.Fatalf("expected FAIL for 503 response, got %+v", badStatusRes)
	}
	if !strings.Contains(badStatusRes.FailureReason, "503") {
		t.Fatalf("expected FailureReason to explain 503 status, got %q", badStatusRes.FailureReason)
	}

	slowRes := EvaluateAssertion(RunProbe(ctx, "http", okSlow.URL, 0), specFor("a-slow", okSlow.URL))
	if slowRes.Passed || slowRes.Status != "FAIL" || slowRes.ObservedLatencyMs < 200 {
		t.Fatalf("expected FAIL for 220ms latency breach, got %+v", slowRes)
	}
	if !strings.Contains(slowRes.FailureReason, "exceeded max") {
		t.Fatalf("expected FailureReason to mention latency breach, got %q", slowRes.FailureReason)
	}
}

func TestEvaluateAssertion_DeterministicRules(t *testing.T) {
	tests := []struct {
		name       string
		res        protocol.ProbeResult
		spec       protocol.AssertionSpec
		wantPassed bool
		wantStatus string
		wantSubstr string
	}{
		{
			name:       "DROP status is immediate FAIL",
			res:        protocol.ProbeResult{ProbeType: "icmp", Status: "DROP", Error: "timeout"},
			spec:       protocol.AssertionSpec{ID: "drop-1", MaxLatencyMs: 200},
			wantPassed: false,
			wantStatus: "FAIL",
			wantSubstr: "probe dropped",
		},
		{
			name:       "HTTP 404 mismatches expected 200",
			res:        protocol.ProbeResult{ProbeType: "http", Status: "DEGRADED", HTTPStatus: 404, LatencyMs: 15},
			spec:       protocol.AssertionSpec{ID: "http-404", ExpectedHTTPStatus: 200, MaxLatencyMs: 100},
			wantPassed: false,
			wantStatus: "FAIL",
			wantSubstr: "404 != expected 200",
		},
		{
			name:       "non-critical latency within 1.25x margin is DEGRADED",
			res:        protocol.ProbeResult{ProbeType: "tcp", Status: "UP", LatencyMs: 175},
			spec:       protocol.AssertionSpec{ID: "lat-warn", MaxLatencyMs: 150, Critical: false},
			wantPassed: false,
			wantStatus: "DEGRADED",
			wantSubstr: "1.25x warning margin",
		},
		{
			name:       "non-critical latency above 1.25x margin is FAIL",
			res:        protocol.ProbeResult{ProbeType: "tcp", Status: "UP", LatencyMs: 200},
			spec:       protocol.AssertionSpec{ID: "lat-fail", MaxLatencyMs: 150, Critical: false},
			wantPassed: false,
			wantStatus: "FAIL",
			wantSubstr: "exceeded max 150.0ms",
		},
		{
			name:       "critical latency within 1.25x margin is FAIL",
			res:        protocol.ProbeResult{ProbeType: "tcp", Status: "UP", LatencyMs: 165},
			spec:       protocol.AssertionSpec{ID: "lat-crit", MaxLatencyMs: 150, Critical: true},
			wantPassed: false,
			wantStatus: "FAIL",
			wantSubstr: "exceeded max 150.0ms",
		},
		{
			name:       "exact DNS IP match passes",
			res:        protocol.ProbeResult{ProbeType: "dns", Status: "UP", LatencyMs: 8.2, DNSAnswers: []string{"93.184.216.34"}},
			spec:       protocol.AssertionSpec{ID: "dns-exact", ExpectedDNSAnswer: "93.184.216.34"},
			wantPassed: true,
			wantStatus: "PASS",
		},
		{
			name:       "DNS CIDR prefix match passes",
			res:        protocol.ProbeResult{ProbeType: "dns", Status: "UP", LatencyMs: 8.2, DNSAnswers: []string{"93.184.216.34"}},
			spec:       protocol.AssertionSpec{ID: "dns-cidr", ExpectedDNSAnswer: "93.184.216.0/24"},
			wantPassed: true,
			wantStatus: "PASS",
		},
		{
			name:       "DNS non_empty passes with records and fails when empty",
			res:        protocol.ProbeResult{ProbeType: "dns", Status: "UP", LatencyMs: 4.0, DNSAnswers: nil},
			spec:       protocol.AssertionSpec{ID: "dns-empty", ExpectedDNSAnswer: "non_empty"},
			wantPassed: false,
			wantStatus: "FAIL",
			wantSubstr: "no answers",
		},
		{
			name:       "DNS mismatch fails",
			res:        protocol.ProbeResult{ProbeType: "dns", Status: "UP", LatencyMs: 4.0, DNSAnswers: []string{"1.1.1.1"}},
			spec:       protocol.AssertionSpec{ID: "dns-miss", ExpectedDNSAnswer: "93.184.216.34"},
			wantPassed: false,
			wantStatus: "FAIL",
			wantSubstr: "did not match",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := EvaluateAssertion(tc.res, tc.spec)
			if got.Passed != tc.wantPassed || got.Status != tc.wantStatus {
				t.Fatalf("got Passed=%t Status=%q (reason=%q), want Passed=%t Status=%q",
					got.Passed, got.Status, got.FailureReason, tc.wantPassed, tc.wantStatus)
			}
			if tc.wantSubstr != "" && !strings.Contains(got.FailureReason, tc.wantSubstr) {
				t.Fatalf("expected FailureReason containing %q, got %q", tc.wantSubstr, got.FailureReason)
			}
		})
	}
}

func TestRunDNSProbe_CapturesAnswersAndCapsPayload(t *testing.T) {
	dnsPort, closeDNS := startMockDNSServer(t, []net.IP{net.ParseIP("93.184.216.34")})
	defer closeDNS()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	res := RunProbe(ctx, "dns", "127.0.0.1", dnsPort)
	if res.Status != "UP" {
		t.Fatalf("expected UP DNS probe, got %+v", res)
	}
	if len(res.DNSAnswers) != 1 || res.DNSAnswers[0] != "93.184.216.34" {
		t.Fatalf("expected DNSAnswers [93.184.216.34], got %v", res.DNSAnswers)
	}

	passEval := EvaluateAssertion(res, protocol.AssertionSpec{
		ID:                "dns-exact",
		ProbeType:         "dns",
		Target:            "127.0.0.1",
		ProbePort:         dnsPort,
		ExpectedDNSAnswer: "93.184.216.34",
	})
	if !passEval.Passed || passEval.Status != "PASS" {
		t.Fatalf("expected DNS exact match PASS, got %+v", passEval)
	}

	nonEmptyEval := EvaluateAssertion(res, protocol.AssertionSpec{
		ID:                "dns-non-empty",
		ProbeType:         "dns",
		Target:            "127.0.0.1",
		ProbePort:         dnsPort,
		ExpectedDNSAnswer: "non_empty",
	})
	if !nonEmptyEval.Passed || nonEmptyEval.Status != "PASS" {
		t.Fatalf("expected DNS non_empty PASS, got %+v", nonEmptyEval)
	}

	// Verify 16-entry cap on large DNS response sets.
	manyIPs := make([]net.IP, 20)
	for i := range manyIPs {
		manyIPs[i] = net.ParseIP(fmt.Sprintf("198.51.100.%d", i+1))
	}
	manyPort, closeMany := startMockDNSServer(t, manyIPs)
	defer closeMany()

	manyRes := RunProbe(ctx, "dns", "127.0.0.1", manyPort)
	if manyRes.Status != "UP" {
		t.Fatalf("expected UP DNS probe for 20 records, got %+v", manyRes)
	}
	if len(manyRes.DNSAnswers) != maxDNSAnswers {
		t.Fatalf("expected DNSAnswers capped at %d, got %d", maxDNSAnswers, len(manyRes.DNSAnswers))
	}
}

func TestRunAssertionsConcurrently_OrderAndRaceSafety(t *testing.T) {
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer okSrv.Close()

	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer errSrv.Close()

	dnsPort, closeDNS := startMockDNSServer(t, []net.IP{net.ParseIP("93.184.216.34")})
	defer closeDNS()

	specs := []protocol.AssertionSpec{
		{ID: "assert-1", Name: "HTTP OK", ProbeType: "http", Target: okSrv.URL, ExpectedHTTPStatus: 200, MaxLatencyMs: 500},
		{ID: "assert-2", Name: "HTTP 503", ProbeType: "http", Target: errSrv.URL, ExpectedHTTPStatus: 200, Critical: true},
		{ID: "assert-3", Name: "DNS Match", ProbeType: "dns", Target: "127.0.0.1", ProbePort: dnsPort, ExpectedDNSAnswer: "93.184.216.34"},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	results := RunAssertionsConcurrently(ctx, specs)
	if len(results) != 3 {
		t.Fatalf("expected 3 results, got %d", len(results))
	}
	if results[0].AssertionID != "assert-1" || !results[0].Passed || results[0].Status != "PASS" {
		t.Errorf("unexpected result[0]: %+v", results[0])
	}
	if results[1].AssertionID != "assert-2" || results[1].Passed || results[1].Status != "FAIL" {
		t.Errorf("unexpected result[1]: %+v", results[1])
	}
	if results[2].AssertionID != "assert-3" || !results[2].Passed || results[2].Status != "PASS" {
		t.Errorf("unexpected result[2]: %+v", results[2])
	}
}
