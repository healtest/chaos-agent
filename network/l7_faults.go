package network

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	// iptables comment tags for deterministic L7 fault teardown & orphan cleanup.
	TagL7DNS = "healtest-l7-dns"
	TagL7TCP = "healtest-l7-tcp"

	// Linux SO_MARK value used by the NXDOMAIN responder when forwarding
	// non-matching or C2 control-plane queries so NAT REDIRECT never loops.
	dnsForwardMark = 0x53
)

// CommandRunner executes an OS command with explicit argument slices (no shell).
type CommandRunner func(name string, args ...string) ([]byte, error)

// DNSForwarder forwards raw UDP DNS queries upstream when a query does not match
// the configured NXDOMAIN domain scope (or targets the C2 control-plane host).
type DNSForwarder func(query []byte) ([]byte, error)

// L7FaultManager manages pure-Go DNS NXDOMAIN/timeout faults and port-scoped
// TCP DROP/REJECT rules with deterministic tagged cleanup.
type L7FaultManager struct {
	mu           sync.Mutex
	runner       CommandRunner
	preserveC2Fn func()
	forwardFn    DNSForwarder

	dnsConn         *net.UDPConn
	dnsPort         int
	dnsTargetDomain string
	dnsC2Host       string
	dnsWG           sync.WaitGroup
}

// NewL7FaultManager creates an L7FaultManager using live iptables and upstream DNS.
func NewL7FaultManager(preserveC2Fn func()) *L7FaultManager {
	return &L7FaultManager{
		runner: func(name string, args ...string) ([]byte, error) {
			// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
			return exec.Command(name, args...).CombinedOutput()
		},
		preserveC2Fn: preserveC2Fn,
	}
}

// NewL7FaultManagerWithRunner creates an L7FaultManager with an injectable command
// runner and optional forwarder for deterministic unit testing without root.
func NewL7FaultManagerWithRunner(runner CommandRunner, preserveC2Fn func(), forwardFn DNSForwarder) *L7FaultManager {
	return &L7FaultManager{
		runner:       runner,
		preserveC2Fn: preserveC2Fn,
		forwardFn:    forwardFn,
	}
}

// ParseDNSQuestion parses the first RFC 1035 question from a raw DNS query packet,
// returning the normalized lowercase QNAME and the end byte offset of the question.
func ParseDNSQuestion(req []byte) (string, int, error) {
	if len(req) < 12 {
		return "", 0, errors.New("dns packet shorter than 12-byte header")
	}
	qdCount := binary.BigEndian.Uint16(req[4:6])
	if qdCount == 0 {
		return "", 12, nil
	}

	offset := 12
	var labels []string
	for {
		if offset >= len(req) {
			return "", 0, errors.New("truncated dns qname")
		}
		length := int(req[offset])
		if length == 0 {
			offset++
			break
		}
		// Compression pointer (rare in queries, handle safely without looping).
		if length&0xC0 == 0xC0 {
			if offset+2 > len(req) {
				return "", 0, errors.New("truncated dns compression pointer")
			}
			offset += 2
			break
		}
		if length > 63 || offset+1+length > len(req) {
			return "", 0, errors.New("invalid dns label length")
		}
		labels = append(labels, strings.ToLower(string(req[offset+1:offset+1+length])))
		offset += 1 + length
	}

	if offset+4 > len(req) {
		return "", 0, errors.New("truncated dns qtype/qclass")
	}
	return strings.Join(labels, "."), offset + 4, nil
}

// BuildNXDomainResponse constructs a valid RFC 1035 DNS response with QR=1,
// RCODE=3 (NXDOMAIN), preserving the original transaction ID and Question section.
func BuildNXDomainResponse(req []byte) ([]byte, error) {
	_, questionEnd, err := ParseDNSQuestion(req)
	if err != nil {
		return nil, err
	}

	qdCount := binary.BigEndian.Uint16(req[4:6])
	outQD := uint16(0)
	var question []byte
	if qdCount > 0 && questionEnd > 12 {
		outQD = 1
		question = req[12:questionEnd]
	}

	resp := make([]byte, 12+len(question))
	resp[0] = req[0]
	resp[1] = req[1]
	// QR=1 (0x80) | preserve Opcode (0x78) & RD (0x01); AA=0, TC=0
	resp[2] = 0x80 | (req[2] & 0x79)
	// RA=1 (0x80) | Z=0 | RCODE=3 (NXDOMAIN)
	resp[3] = 0x83
	binary.BigEndian.PutUint16(resp[4:6], outQD)
	// ANCOUNT, NSCOUNT, ARCOUNT remain 0.
	copy(resp[12:], question)
	return resp, nil
}

func sanitizeDomain(raw string) (string, error) {
	clean := strings.TrimSpace(strings.ToLower(raw))
	clean = strings.Trim(clean, ".")
	if clean == "" {
		return "", nil
	}
	for i := 0; i < len(clean); i++ {
		c := clean[i]
		valid := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_'
		if !valid {
			return "", fmt.Errorf("invalid dns_target_domain %q", raw)
		}
	}
	return clean, nil
}

func domainShouldReturnNXDomain(qname, targetDomain, c2Host string) bool {
	normQ := strings.Trim(strings.ToLower(strings.TrimSpace(qname)), ".")
	normC2 := strings.Trim(strings.ToLower(strings.TrimSpace(c2Host)), ".")
	if normC2 != "" && normQ == normC2 {
		return false
	}
	if targetDomain == "" {
		return true
	}
	return normQ == targetDomain || strings.HasSuffix(normQ, "."+targetDomain)
}

func readUpstreamDNSServer() string {
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return "8.8.8.8:53"
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) >= 2 && fields[0] == "nameserver" {
			ip := net.ParseIP(fields[1])
			if ip == nil || ip.IsLoopback() {
				continue
			}
			return net.JoinHostPort(ip.String(), "53")
		}
	}
	return "8.8.8.8:53"
}

func defaultForwardDNS(query []byte) ([]byte, error) {
	upstream := readUpstreamDNSServer()
	dialer := net.Dialer{
		Timeout: 2 * time.Second,
		Control: func(_, _ string, rawConn syscall.RawConn) error {
			_ = rawConn.Control(func(fd uintptr) {
				// Mark forwarded packets so iptables NAT RETURN bypasses redirection.
				_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, dnsForwardMark)
			})
			return nil
		},
	}
	conn, err := dialer.Dial("udp4", upstream)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// StartDNSNXDomain starts the pure-Go UDP NXDOMAIN responder on 127.0.0.1:<ephemeralPort>
// and installs tagged iptables NAT redirect rules on UDP port 53. Returns the bound port.
func (m *L7FaultManager) StartDNSNXDomain(targetDomain, c2Host string) (int, error) {
	normDomain, err := sanitizeDomain(targetDomain)
	if err != nil {
		return 0, err
	}

	_ = m.ClearDNSFaults()

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return 0, fmt.Errorf("bind local nxdomain udp responder: %w", err)
	}
	port := conn.LocalAddr().(*net.UDPAddr).Port

	if m.preserveC2Fn != nil {
		m.preserveC2Fn()
	}

	// Bypass packets marked by the responder's own upstream forwarder to avoid NAT loops.
	markRule := []string{
		"-t", "nat", "-A", "OUTPUT",
		"-m", "mark", "--mark", fmt.Sprintf("0x%x", dnsForwardMark),
		"-p", "udp", "--dport", "53",
		"-m", "comment", "--comment", TagL7DNS,
		"-j", "RETURN",
	}
	if out, runErr := m.runner("iptables", markRule...); runErr != nil {
		_ = conn.Close()
		return 0, fmt.Errorf("install dns nat bypass rule: %w (%s)", runErr, strings.TrimSpace(string(out)))
	}

	redirectRule := []string{
		"-t", "nat", "-A", "OUTPUT",
		"-p", "udp", "--dport", "53",
		"-m", "comment", "--comment", TagL7DNS,
		"-j", "REDIRECT", "--to-ports", strconv.Itoa(port),
	}
	if out, runErr := m.runner("iptables", redirectRule...); runErr != nil {
		_ = conn.Close()
		_ = m.deleteTaggedRules("nat", "OUTPUT", TagL7DNS)
		return 0, fmt.Errorf("install dns nxdomain redirect rule: %w (%s)", runErr, strings.TrimSpace(string(out)))
	}

	m.mu.Lock()
	m.dnsConn = conn
	m.dnsPort = port
	m.dnsTargetDomain = normDomain
	m.dnsC2Host = strings.Trim(strings.ToLower(strings.TrimSpace(c2Host)), ".")
	forwarder := m.forwardFn
	if forwarder == nil {
		forwarder = defaultForwardDNS
	}
	m.dnsWG.Add(1)
	go m.serveDNSNXDomain(conn, normDomain, m.dnsC2Host, forwarder)
	m.mu.Unlock()

	return port, nil
}

func (m *L7FaultManager) serveDNSNXDomain(conn *net.UDPConn, targetDomain, c2Host string, forwarder DNSForwarder) {
	defer m.dnsWG.Done()
	buf := make([]byte, 4096)
	for {
		n, remoteAddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		query := make([]byte, n)
		copy(query, buf[:n])

		qname, _, parseErr := ParseDNSQuestion(query)
		if parseErr != nil {
			continue
		}

		if domainShouldReturnNXDomain(qname, targetDomain, c2Host) {
			if resp, buildErr := BuildNXDomainResponse(query); buildErr == nil {
				_, _ = conn.WriteToUDP(resp, remoteAddr)
			}
			continue
		}

		if resp, fwdErr := forwarder(query); fwdErr == nil && len(resp) >= 12 {
			_, _ = conn.WriteToUDP(resp, remoteAddr)
		}
	}
}

// StopDNSNXDomain cleanly stops the local UDP NXDOMAIN listener if running.
func (m *L7FaultManager) StopDNSNXDomain() {
	m.mu.Lock()
	conn := m.dnsConn
	m.dnsConn = nil
	m.dnsPort = 0
	m.dnsTargetDomain = ""
	m.dnsC2Host = ""
	m.mu.Unlock()

	if conn != nil {
		_ = conn.Close()
		m.dnsWG.Wait()
	}
}

// DNSListenPort returns the currently bound local NXDOMAIN UDP port (0 if inactive).
func (m *L7FaultManager) DNSListenPort() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.dnsPort
}

// ApplyDNSTimeout installs tagged iptables DROP rules on egress UDP and TCP port 53.
func (m *L7FaultManager) ApplyDNSTimeout() error {
	_ = m.ClearDNSFaults()
	if m.preserveC2Fn != nil {
		m.preserveC2Fn()
	}

	udpArgs := []string{"-A", "OUTPUT", "-p", "udp", "--dport", "53", "-m", "comment", "--comment", TagL7DNS, "-j", "DROP"}
	if out, err := m.runner("iptables", udpArgs...); err != nil {
		return fmt.Errorf("install dns udp timeout rule: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	tcpArgs := []string{"-A", "OUTPUT", "-p", "tcp", "--dport", "53", "-m", "comment", "--comment", TagL7DNS, "-j", "DROP"}
	if out, err := m.runner("iptables", tcpArgs...); err != nil {
		_ = m.deleteTaggedRules("filter", "OUTPUT", TagL7DNS)
		return fmt.Errorf("install dns tcp timeout rule: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// ClearDNSFaults stops any running NXDOMAIN responder and removes all tagged DNS rules.
func (m *L7FaultManager) ClearDNSFaults() error {
	m.StopDNSNXDomain()
	var errs []string
	if err := m.deleteTaggedRules("nat", "OUTPUT", TagL7DNS); err != nil {
		errs = append(errs, err.Error())
	}
	if err := m.deleteTaggedRules("filter", "OUTPUT", TagL7DNS); err != nil {
		errs = append(errs, err.Error())
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func validateTCPTargetIP(raw string) (string, error) {
	clean := strings.TrimSpace(raw)
	if clean == "" {
		return "", nil
	}
	if strings.Contains(clean, "/") {
		_, ipNet, err := net.ParseCIDR(clean)
		if err != nil {
			return "", fmt.Errorf("invalid target_ip CIDR %q: %w", raw, err)
		}
		return ipNet.String(), nil
	}
	ip := net.ParseIP(clean)
	if ip == nil {
		return "", fmt.Errorf("invalid target_ip %q: expected IPv4/IPv6 address or CIDR", raw)
	}
	return ip.String(), nil
}

func targetMatchesC2Host(cleanTarget, c2Host string) bool {
	cleanC2 := strings.TrimSpace(c2Host)
	if cleanC2 == "" {
		return true
	}
	if strings.EqualFold(cleanTarget, cleanC2) {
		return true
	}
	c2IP := net.ParseIP(cleanC2)
	if c2IP == nil {
		return false
	}
	if strings.Contains(cleanTarget, "/") {
		if _, ipNet, err := net.ParseCIDR(cleanTarget); err == nil {
			return ipNet.Contains(c2IP)
		}
		return false
	}
	if tgtIP := net.ParseIP(cleanTarget); tgtIP != nil {
		return tgtIP.Equal(c2IP)
	}
	return false
}

// ApplyTCPFault validates port/target/mode and installs a tagged port-scoped TCP
// DROP or REJECT (--reject-with tcp-reset) rule while protecting C2 and SSH port 22.
func (m *L7FaultManager) ApplyTCPFault(targetIP string, port int, mode string, c2Host string, c2Port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("invalid target_port %d: must be in 1..65535", port)
	}

	normMode := strings.ToLower(strings.TrimSpace(mode))
	if normMode == "" {
		normMode = "drop"
	}
	if normMode != "drop" && normMode != "reset" {
		return fmt.Errorf("invalid tcp_mode %q: expected \"drop\" or \"reset\"", mode)
	}

	cleanTarget, err := validateTCPTargetIP(targetIP)
	if err != nil {
		return err
	}

	// Never block SSH management port 22.
	if port == 22 {
		return errors.New("refusing TCP fault on protected management port 22 (SSH)")
	}

	// Never allow a TCP fault that could sever the active C2 control-plane WebSocket.
	if c2Port > 0 && port == c2Port && (cleanTarget == "" || targetMatchesC2Host(cleanTarget, c2Host)) {
		return fmt.Errorf("refusing TCP fault on active C2 control-plane %s:%d", c2Host, c2Port)
	}

	if m.preserveC2Fn != nil {
		m.preserveC2Fn()
	}

	args := []string{"-A", "OUTPUT"}
	if cleanTarget != "" {
		args = append(args, "-d", cleanTarget)
	}
	args = append(args,
		"-p", "tcp",
		"--dport", strconv.Itoa(port),
		"-m", "comment", "--comment", TagL7TCP,
	)
	if normMode == "reset" {
		args = append(args, "-j", "REJECT", "--reject-with", "tcp-reset")
	} else {
		args = append(args, "-j", "DROP")
	}

	if out, runErr := m.runner("iptables", args...); runErr != nil {
		return fmt.Errorf("install tcp fault rule: %w (%s)", runErr, strings.TrimSpace(string(out)))
	}
	return nil
}

// ClearTCPFaults removes all tagged port-scoped TCP fault rules from filter OUTPUT.
func (m *L7FaultManager) ClearTCPFaults() error {
	return m.deleteTaggedRules("filter", "OUTPUT", TagL7TCP)
}

// ClearAllL7Faults deterministically tears down all DNS NXDOMAIN/timeout rules,
// local UDP listeners, and port-scoped TCP fault rules.
func (m *L7FaultManager) ClearAllL7Faults() error {
	var errs []string
	if err := m.ClearDNSFaults(); err != nil {
		errs = append(errs, err.Error())
	}
	if err := m.ClearTCPFaults(); err != nil {
		errs = append(errs, err.Error())
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func (m *L7FaultManager) deleteTaggedRules(table, chain, tag string) error {
	listArgs := []string{"-S", chain}
	if table != "" && table != "filter" {
		listArgs = append([]string{"-t", table}, listArgs...)
	}
	out, err := m.runner("iptables", listArgs...)
	if err != nil {
		// If iptables is unavailable or table is empty/unsupported, treat cleanup as no-op.
		return nil
	}

	lines := strings.Split(string(out), "\n")
	var errs []string
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, "-A "+chain+" ") || !strings.Contains(line, tag) {
			continue
		}
		tokens := parseIPTablesTokens(line)
		if len(tokens) < 2 || tokens[0] != "-A" {
			continue
		}
		tokens[0] = "-D"
		delArgs := tokens
		if table != "" && table != "filter" {
			delArgs = append([]string{"-t", table}, delArgs...)
		}
		if delOut, delErr := m.runner("iptables", delArgs...); delErr != nil {
			errs = append(errs, fmt.Sprintf("delete %s rule: %v (%s)", tag, delErr, strings.TrimSpace(string(delOut))))
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// parseIPTablesTokens splits an `iptables -S` output line into argv tokens,
// stripping surrounding double quotes around comment values.
func parseIPTablesTokens(line string) []string {
	var tokens []string
	var cur strings.Builder
	inQuote := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '"':
			inQuote = !inQuote
		case (c == ' ' || c == '\t') && !inQuote:
			if cur.Len() > 0 {
				tokens = append(tokens, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() > 0 {
		tokens = append(tokens, cur.String())
	}
	return tokens
}
