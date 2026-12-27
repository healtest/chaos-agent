package network

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HealTest/chaos-agent/pkg/protocol"
)

var (
	pingTimeRegex = regexp.MustCompile(`time=([0-9.]+)\s*ms`)
	hopLineRegex  = regexp.MustCompile(`^\s*(\d+)\s+([0-9a-fA-F.:*]+)\s+.*?([0-9.]+)\s*ms`)
)

// NormalizeProbeType returns one of icmp, tcp, http, dns.
func NormalizeProbeType(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "tcp":
		return "tcp"
	case "http", "https":
		return "http"
	case "dns":
		return "dns"
	default:
		return "icmp"
	}
}

// SanitizeProbeHost extracts a safe host/IP (or URL for http) rejecting shell metacharacters.
func SanitizeProbeHost(raw string) (string, error) {
	clean := strings.TrimSpace(raw)
	if clean == "" {
		return "", fmt.Errorf("empty target")
	}
	for _, bad := range []string{";", "|", "&", "$", "`", "\n", "\r", " ", "\t"} {
		if strings.Contains(clean, bad) {
			return "", fmt.Errorf("invalid character in probe target")
		}
	}
	return clean, nil
}

// RunProbe executes an ICMP, TCP, HTTP(S), or DNS synthetic probe with a bounded timeout.
func RunProbe(ctx context.Context, probeType, target string, port int) protocol.ProbeResult {
	pt := NormalizeProbeType(probeType)
	safeTarget, err := SanitizeProbeHost(target)
	if err != nil {
		return protocol.ProbeResult{ProbeType: pt, Status: "DROP", LatencyStr: "N/A", Error: err.Error()}
	}

	switch pt {
	case "tcp":
		return runTCPProbe(ctx, safeTarget, port)
	case "http":
		return runHTTPProbe(ctx, safeTarget, port)
	case "dns":
		return runDNSProbe(ctx, safeTarget, port)
	default:
		return runICMPProbe(ctx, safeTarget)
	}
}

// RunProbesConcurrently executes independent probes for each distinct target in parallel.
func RunProbesConcurrently(ctx context.Context, probeType string, targets []string, port int) map[string]protocol.ProbeResult {
	results := make(map[string]protocol.ProbeResult, len(targets))
	seen := make(map[string]struct{}, len(targets))
	unique := make([]string, 0, len(targets))
	for _, raw := range targets {
		clean := strings.TrimSpace(raw)
		if clean == "" {
			continue
		}
		if _, exists := seen[clean]; exists {
			continue
		}
		seen[clean] = struct{}{}
		unique = append(unique, clean)
	}

	var (
		wg sync.WaitGroup
		mu sync.Mutex
	)
	for _, target := range unique {
		wg.Add(1)
		go func(tgt string) {
			defer wg.Done()
			res := RunProbe(ctx, probeType, tgt, port)
			mu.Lock()
			results[tgt] = res
			mu.Unlock()
		}(target)
	}
	wg.Wait()
	return results
}

func runICMPProbe(ctx context.Context, target string) protocol.ProbeResult {
	host := extractHostOnly(target)
	// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
	out, err := exec.CommandContext(ctx, "ping", "-c", "1", "-W", "1", host).CombinedOutput()
	if err != nil {
		// Retry once on transient loss
		// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
		out, err = exec.CommandContext(ctx, "ping", "-c", "1", "-W", "1", host).CombinedOutput()
	}
	output := string(out)
	if err != nil || strings.Contains(output, "100% packet loss") || strings.Contains(output, "errors") {
		return protocol.ProbeResult{ProbeType: "icmp", Status: "DROP", LatencyStr: "N/A"}
	}
	if m := pingTimeRegex.FindStringSubmatch(output); len(m) > 1 {
		val, _ := strconv.ParseFloat(m[1], 64)
		return protocol.ProbeResult{
			ProbeType:  "icmp",
			Status:     "UP",
			LatencyMs:  val,
			LatencyStr: fmt.Sprintf("%.1fms", val),
		}
	}
	return protocol.ProbeResult{ProbeType: "icmp", Status: "UP", LatencyStr: "1.0ms", LatencyMs: 1.0}
}

func runTCPProbe(ctx context.Context, target string, port int) protocol.ProbeResult {
	host := extractHostOnly(target)
	if port <= 0 {
		if _, pStr, err := net.SplitHostPort(target); err == nil {
			if p, err := strconv.Atoi(pStr); err == nil && p > 0 {
				port = p
			}
		}
	}
	if port <= 0 {
		port = 443
	}

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	elapsed := float64(time.Since(start).Microseconds()) / 1000.0
	if err != nil {
		return protocol.ProbeResult{
			ProbeType:  "tcp",
			ProbePort:  port,
			Status:     "DROP",
			LatencyStr: "N/A",
			Error:      err.Error(),
		}
	}
	_ = conn.Close()
	return protocol.ProbeResult{
		ProbeType:  "tcp",
		ProbePort:  port,
		Status:     "UP",
		LatencyMs:  round1(elapsed),
		TCPMs:      round1(elapsed),
		LatencyStr: fmt.Sprintf("%.1fms", elapsed),
	}
}

func runHTTPProbe(ctx context.Context, target string, port int) protocol.ProbeResult {
	targetURL := target
	if !strings.HasPrefix(targetURL, "http://") && !strings.HasPrefix(targetURL, "https://") {
		if port == 80 {
			targetURL = "http://" + targetURL
		} else if port > 0 && port != 443 {
			targetURL = fmt.Sprintf("https://%s:%d", targetURL, port)
		} else {
			targetURL = "https://" + targetURL
		}
	}

	if _, err := url.ParseRequestURI(targetURL); err != nil {
		return protocol.ProbeResult{ProbeType: "http", Status: "DROP", LatencyStr: "N/A", Error: err.Error()}
	}

	var dnsStart, connStart, tlsStart time.Time
	var dnsMs, tcpMs, tlsMs float64

	trace := &httptrace.ClientTrace{
		DNSStart: func(_ httptrace.DNSStartInfo) { dnsStart = time.Now() },
		DNSDone: func(_ httptrace.DNSDoneInfo) {
			if !dnsStart.IsZero() {
				dnsMs = float64(time.Since(dnsStart).Microseconds()) / 1000.0
			}
		},
		ConnectStart: func(_, _ string) { connStart = time.Now() },
		ConnectDone: func(_, _ string, _ error) {
			if !connStart.IsZero() {
				tcpMs = float64(time.Since(connStart).Microseconds()) / 1000.0
			}
		},
		TLSHandshakeStart: func() { tlsStart = time.Now() },
		TLSHandshakeDone: func(_ tls.ConnectionState, _ error) {
			if !tlsStart.IsZero() {
				tlsMs = float64(time.Since(tlsStart).Microseconds()) / 1000.0
			}
		},
	}

	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, targetURL, nil)
	if err != nil {
		return protocol.ProbeResult{ProbeType: "http", Status: "DROP", LatencyStr: "N/A", Error: err.Error()}
	}
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
		},
	}

	start := time.Now()
	resp, err := client.Do(req)
	totalMs := float64(time.Since(start).Microseconds()) / 1000.0
	if err != nil {
		return protocol.ProbeResult{
			ProbeType:  "http",
			ProbePort:  port,
			Status:     "DROP",
			LatencyStr: "N/A",
			DNSMs:      round1(dnsMs),
			TCPMs:      round1(tcpMs),
			TLSMs:      round1(tlsMs),
			Error:      err.Error(),
		}
	}
	defer resp.Body.Close()

	status := "UP"
	if resp.StatusCode >= 500 {
		status = "DROP"
	} else if resp.StatusCode >= 400 {
		status = "DEGRADED"
	}

	return protocol.ProbeResult{
		ProbeType:  "http",
		ProbePort:  port,
		Status:     status,
		LatencyMs:  round1(totalMs),
		LatencyStr: fmt.Sprintf("%.1fms", totalMs),
		HTTPStatus: resp.StatusCode,
		DNSMs:      round1(dnsMs),
		TCPMs:      round1(tcpMs),
		TLSMs:      round1(tlsMs),
	}
}

func runDNSProbe(ctx context.Context, target string, port int) protocol.ProbeResult {
	host := extractHostOnly(target)
	if net.ParseIP(host) != nil {
		// When given a resolver IP (e.g. 8.8.8.8), query a standard domain through it
		resolverAddr := net.JoinHostPort(host, strconv.Itoa(defaultDNSPort(port)))
		r := &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				d := net.Dialer{Timeout: 2 * time.Second}
				return d.DialContext(ctx, network, resolverAddr)
			},
		}
		start := time.Now()
		_, err := r.LookupHost(ctx, "example.com")
		elapsed := float64(time.Since(start).Microseconds()) / 1000.0
		if err != nil {
			return protocol.ProbeResult{ProbeType: "dns", ProbePort: defaultDNSPort(port), Status: "DROP", LatencyStr: "N/A", Error: err.Error()}
		}
		return protocol.ProbeResult{
			ProbeType:  "dns",
			ProbePort:  defaultDNSPort(port),
			Status:     "UP",
			LatencyMs:  round1(elapsed),
			DNSMs:      round1(elapsed),
			LatencyStr: fmt.Sprintf("%.1fms", elapsed),
		}
	}

	r := &net.Resolver{PreferGo: true}
	start := time.Now()
	_, err := r.LookupHost(ctx, host)
	elapsed := float64(time.Since(start).Microseconds()) / 1000.0
	if err != nil {
		return protocol.ProbeResult{ProbeType: "dns", ProbePort: defaultDNSPort(port), Status: "DROP", LatencyStr: "N/A", Error: err.Error()}
	}
	return protocol.ProbeResult{
		ProbeType:  "dns",
		ProbePort:  defaultDNSPort(port),
		Status:     "UP",
		LatencyMs:  round1(elapsed),
		DNSMs:      round1(elapsed),
		LatencyStr: fmt.Sprintf("%.1fms", elapsed),
	}
}

func defaultDNSPort(port int) int {
	if port > 0 {
		return port
	}
	return 53
}

func extractHostOnly(raw string) string {
	s := strings.TrimSpace(raw)
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		return h
	}
	return s
}

func round1(v float64) float64 {
	return float64(int(v*10+0.5)) / 10.0
}

// TracePath captures up to maxHops (<=15) hop-by-hop latencies via traceroute/mtr when available.
func TracePath(ctx context.Context, target string, maxHops int) []protocol.PathHop {
	if maxHops <= 0 || maxHops > 15 {
		maxHops = 15
	}
	safe, err := SanitizeProbeHost(target)
	if err != nil {
		return nil
	}
	host := extractHostOnly(safe)

	// Try system traceroute with numeric output and 1s probe timeout
	// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
	out, err := exec.CommandContext(ctx, "traceroute", "-n", "-q", "1", "-w", "1", "-m", strconv.Itoa(maxHops), host).CombinedOutput()
	if err != nil && len(out) == 0 {
		return nil
	}
	return ParseTracerouteOutput(string(out))
}

// ParseTracerouteOutput parses numeric traceroute output into structured protocol.PathHop slices.
func ParseTracerouteOutput(output string) []protocol.PathHop {
	lines := strings.Split(output, "\n")
	hops := make([]protocol.PathHop, 0, 8)
	for _, line := range lines {
		m := hopLineRegex.FindStringSubmatch(line)
		if len(m) < 4 {
			continue
		}
		idx, _ := strconv.Atoi(m[1])
		ip := strings.TrimSpace(m[2])
		rtt, _ := strconv.ParseFloat(m[3], 64)
		loss := 0.0
		if ip == "*" {
			loss = 100.0
		}
		hops = append(hops, protocol.PathHop{
			HopIndex: idx,
			IP:       ip,
			RTTMs:    round1(rtt),
			LossPct:  loss,
		})
	}
	return hops
}

// ExtractC2HostPort parses C2_URL into host and TCP port for management-plane iptables protection (US-41).
func ExtractC2HostPort(c2URL string) (string, int) {
	u, err := url.Parse(strings.TrimSpace(c2URL))
	if err != nil || u.Hostname() == "" {
		return "", 0
	}
	host := u.Hostname()
	port := 80
	if u.Scheme == "wss" || u.Scheme == "https" {
		port = 443
	}
	if pStr := u.Port(); pStr != "" {
		if p, err := strconv.Atoi(pStr); err == nil && p > 0 {
			port = p
		}
	}
	return host, port
}
