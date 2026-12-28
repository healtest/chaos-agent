package network

import (
	"encoding/binary"
	"fmt"
	"net"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

type recordedCmd struct {
	name string
	args []string
}

type mockIPTablesRunner struct {
	mu          sync.Mutex
	cmds        []recordedCmd
	filterRules []string
	natRules    []string
}

func (r *mockIPTablesRunner) run(name string, args ...string) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	copied := append([]string(nil), args...)
	r.cmds = append(r.cmds, recordedCmd{name: name, args: copied})

	if name != "iptables" {
		return nil, nil
	}

	table := "filter"
	rest := args
	if len(rest) >= 2 && rest[0] == "-t" {
		table = rest[1]
		rest = rest[2:]
	}

	if len(rest) >= 2 && rest[0] == "-S" {
		if table == "nat" {
			return []byte(strings.Join(r.natRules, "\n")), nil
		}
		return []byte(strings.Join(r.filterRules, "\n")), nil
	}

	if len(rest) >= 2 && rest[0] == "-A" {
		line := strings.Join(rest, " ")
		if table == "nat" {
			r.natRules = append(r.natRules, line)
		} else {
			r.filterRules = append(r.filterRules, line)
		}
		return nil, nil
	}

	if len(rest) >= 2 && rest[0] == "-D" {
		matchLine := "-A " + strings.Join(rest[1:], " ")
		if table == "nat" {
			r.natRules = removeFirstMatch(r.natRules, matchLine)
		} else {
			r.filterRules = removeFirstMatch(r.filterRules, matchLine)
		}
		return nil, nil
	}
	return nil, nil
}

func removeFirstMatch(slice []string, target string) []string {
	for i, v := range slice {
		if v == target {
			return append(slice[:i], slice[i+1:]...)
		}
	}
	return slice
}

func buildTestDNSQuery(txID uint16, domain string) []byte {
	pkt := make([]byte, 12)
	binary.BigEndian.PutUint16(pkt[0:2], txID)
	pkt[2] = 0x01 // RD=1
	pkt[3] = 0x00
	binary.BigEndian.PutUint16(pkt[4:6], 1) // QDCOUNT=1

	for _, label := range strings.Split(strings.Trim(domain, "."), ".") {
		pkt = append(pkt, byte(len(label)))
		pkt = append(pkt, []byte(label)...)
	}
	pkt = append(pkt, 0x00)       // root terminator
	pkt = append(pkt, 0x00, 0x01) // QTYPE = A
	pkt = append(pkt, 0x00, 0x01) // QCLASS = IN
	return pkt
}

func TestDNSNXDomainResponder_LiveUDPAndDomainScoping(t *testing.T) {
	mock := &mockIPTablesRunner{}
	preserved := 0

	forwarded := make(chan string, 4)
	fakeForwarder := func(query []byte) ([]byte, error) {
		qname, _, _ := ParseDNSQuestion(query)
		forwarded <- qname
		resp := make([]byte, len(query))
		copy(resp, query)
		resp[2] = 0x81 // QR=1, RD=1
		resp[3] = 0x80 // RA=1, RCODE=0 (NOERROR)
		return resp, nil
	}

	mgr := NewL7FaultManagerWithRunner(mock.run, func() { preserved++ }, fakeForwarder)
	t.Cleanup(func() {
		_ = mgr.ClearAllL7Faults()
	})

	port, err := mgr.StartDNSNXDomain("api.example.com", "c2.healtest.local")
	if err != nil {
		t.Fatalf("StartDNSNXDomain failed: %v", err)
	}
	if port <= 0 {
		t.Fatalf("expected positive ephemeral UDP port, got %d", port)
	}
	if preserved == 0 {
		t.Fatal("expected preserveC2Fn to be invoked before installing NAT rules")
	}

	conn, err := net.DialTimeout("udp4", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
	if err != nil {
		t.Fatalf("dial local NXDOMAIN responder: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	// 1. Query matching DNSTargetDomain must receive RCODE=3 (NXDOMAIN) with matching TxID.
	const txID = uint16(0xBEEF)
	query := buildTestDNSQuery(txID, "v1.api.example.com")
	if _, err := conn.Write(query); err != nil {
		t.Fatalf("write dns query: %v", err)
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read dns response: %v", err)
	}
	resp := buf[:n]
	if len(resp) < 12 {
		t.Fatalf("short DNS response: %d bytes", len(resp))
	}
	gotTxID := binary.BigEndian.Uint16(resp[0:2])
	if gotTxID != txID {
		t.Fatalf("expected TxID 0x%04x, got 0x%04x", txID, gotTxID)
	}
	if resp[2]&0x80 == 0 {
		t.Fatalf("expected QR=1 in response flags, got 0x%02x", resp[2])
	}
	rcode := resp[3] & 0x0F
	if rcode != 3 {
		t.Fatalf("expected RCODE=3 (NXDOMAIN), got %d", rcode)
	}
	qname, _, err := ParseDNSQuestion(resp)
	if err != nil || qname != "v1.api.example.com" {
		t.Fatalf("expected preserved question v1.api.example.com, got %q (err=%v)", qname, err)
	}

	// 2. Query for C2 control-plane hostname MUST bypass NXDOMAIN and forward upstream.
	c2Query := buildTestDNSQuery(0x1234, "c2.healtest.local")
	if _, err := conn.Write(c2Query); err != nil {
		t.Fatalf("write c2 dns query: %v", err)
	}
	n, err = conn.Read(buf)
	if err != nil {
		t.Fatalf("read c2 forwarded dns response: %v", err)
	}
	if rcode := buf[3] & 0x0F; rcode != 0 {
		t.Fatalf("expected RCODE=0 for forwarded C2 query, got %d (len=%d)", rcode, n)
	}
	select {
	case gotFwd := <-forwarded:
		if gotFwd != "c2.healtest.local" {
			t.Fatalf("expected forwarded qname c2.healtest.local, got %q", gotFwd)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for upstream forward of C2 hostname")
	}

	// 3. ClearAllL7Faults stops responder and deletes all NAT rules idempotently.
	if err := mgr.ClearAllL7Faults(); err != nil {
		t.Fatalf("ClearAllL7Faults failed: %v", err)
	}
	if mgr.DNSListenPort() != 0 {
		t.Fatalf("expected DNSListenPort=0 after cleanup, got %d", mgr.DNSListenPort())
	}
	if len(mock.natRules) != 0 || len(mock.filterRules) != 0 {
		t.Fatalf("expected zero leftover iptables rules, got nat=%v filter=%v", mock.natRules, mock.filterRules)
	}
	// Second cleanup call must be an idempotent no-op.
	if err := mgr.ClearAllL7Faults(); err != nil {
		t.Fatalf("second ClearAllL7Faults failed: %v", err)
	}
}

func TestApplyTCPFault_ValidationC2ProtectionAndArgs(t *testing.T) {
	mock := &mockIPTablesRunner{}
	preserved := 0
	mgr := NewL7FaultManagerWithRunner(mock.run, func() { preserved++ }, nil)

	// Invalid ports rejected
	for _, badPort := range []int{-1, 0, 65536, 70000} {
		if err := mgr.ApplyTCPFault("10.10.10.254", badPort, "reset", "10.10.10.1", 8080); err == nil {
			t.Errorf("expected invalid port %d to be rejected", badPort)
		}
	}

	// Invalid modes & injection attempts rejected
	if err := mgr.ApplyTCPFault("10.10.10.254", 5432, "drop; rm -rf /", "10.10.10.1", 8080); err == nil {
		t.Fatal("expected shell-injection tcp_mode to be rejected")
	}
	if err := mgr.ApplyTCPFault("10.10.10.254; reboot", 5432, "reset", "10.10.10.1", 8080); err == nil {
		t.Fatal("expected shell-injection target_ip to be rejected")
	}

	// Protected SSH port 22 rejected
	if err := mgr.ApplyTCPFault("10.10.10.254", 22, "drop", "10.10.10.1", 8080); err == nil {
		t.Fatal("expected SSH port 22 to be rejected")
	}

	// Active C2 control-plane host:port rejected (exact IP, CIDR, and wildcard target)
	if err := mgr.ApplyTCPFault("10.10.10.1", 8080, "reset", "10.10.10.1", 8080); err == nil {
		t.Fatal("expected exact C2 host:port to be rejected")
	}
	if err := mgr.ApplyTCPFault("10.10.10.0/24", 8080, "drop", "10.10.10.1", 8080); err == nil {
		t.Fatal("expected CIDR covering C2 host on C2 port to be rejected")
	}
	if err := mgr.ApplyTCPFault("", 8080, "reset", "c2.example.com", 8080); err == nil {
		t.Fatal("expected wildcard target on C2 port to be rejected")
	}
	if len(mock.cmds) != 0 {
		t.Fatalf("expected 0 iptables invocations for rejected commands, got %+v", mock.cmds)
	}

	// Valid port-scoped TCP RESET rule
	if err := mgr.ApplyTCPFault("10.10.10.254", 5432, "reset", "10.10.10.1", 8080); err != nil {
		t.Fatalf("ApplyTCPFault(reset) failed: %v", err)
	}
	wantReset := []string{
		"-A", "OUTPUT", "-d", "10.10.10.254", "-p", "tcp", "--dport", "5432",
		"-m", "comment", "--comment", TagL7TCP, "-j", "REJECT", "--reject-with", "tcp-reset",
	}
	if len(mock.cmds) != 1 || !reflect.DeepEqual(mock.cmds[0].args, wantReset) {
		t.Fatalf("unexpected TCP reset iptables args:\n got: %+v\nwant: %+v", mock.cmds, wantReset)
	}

	// Valid port-scoped TCP DROP rule without TargetIP (different port from C2)
	if err := mgr.ApplyTCPFault("", 6379, "drop", "10.10.10.1", 8080); err != nil {
		t.Fatalf("ApplyTCPFault(drop) failed: %v", err)
	}
	wantDrop := []string{
		"-A", "OUTPUT", "-p", "tcp", "--dport", "6379",
		"-m", "comment", "--comment", TagL7TCP, "-j", "DROP",
	}
	if len(mock.cmds) != 2 || !reflect.DeepEqual(mock.cmds[1].args, wantDrop) {
		t.Fatalf("unexpected TCP drop iptables args:\n got: %+v\nwant: %+v", mock.cmds[1].args, wantDrop)
	}
	if preserved != 2 {
		t.Fatalf("expected preserveC2Fn called twice, got %d", preserved)
	}

	// Deterministic tagged cleanup removes both rules cleanly and idempotently
	if err := mgr.ClearAllL7Faults(); err != nil {
		t.Fatalf("ClearAllL7Faults failed: %v", err)
	}
	if len(mock.filterRules) != 0 {
		t.Fatalf("expected 0 remaining TCP rules after cleanup, got %v", mock.filterRules)
	}
	if err := mgr.ClearAllL7Faults(); err != nil {
		t.Fatalf("idempotent second ClearAllL7Faults failed: %v", err)
	}
}

func TestApplyDNSTimeout_TaggedRulesAndCleanup(t *testing.T) {
	mock := &mockIPTablesRunner{}
	mgr := NewL7FaultManagerWithRunner(mock.run, nil, nil)

	if err := mgr.ApplyDNSTimeout(); err != nil {
		t.Fatalf("ApplyDNSTimeout failed: %v", err)
	}
	if len(mock.filterRules) != 2 {
		t.Fatalf("expected 2 tagged DNS DROP rules (udp+tcp), got %v", mock.filterRules)
	}
	if err := mgr.ClearDNSFaults(); err != nil {
		t.Fatalf("ClearDNSFaults failed: %v", err)
	}
	if len(mock.filterRules) != 0 {
		t.Fatalf("expected 0 remaining DNS rules after ClearDNSFaults, got %v", mock.filterRules)
	}
}
