package host

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
)

type mockProcessLister struct {
	procs []ProcessInfo
	err   error
}

func (m mockProcessLister) List() ([]ProcessInfo, error) {
	return m.procs, m.err
}

type recordedSignal struct {
	pid int
	sig syscall.Signal
}

func TestValidateKillTarget_FailClosedByDefault(t *testing.T) {
	if err := ValidateKillTarget("nginx", "SIGTERM", nil); err == nil {
		t.Fatal("expected fail-closed denial with nil allowlist")
	}
	if err := ValidateKillTarget("nginx", "SIGTERM", []string{}); err == nil {
		t.Fatal("expected fail-closed denial with empty allowlist")
	}
	if err := ValidateKillTarget("nginx", "SIGTERM", []string{"demo-app"}); err == nil {
		t.Fatal("expected denial for process not in allowlist")
	}
}

func TestValidateKillTarget_ImmutableDenylistOverridesAllowlist(t *testing.T) {
	critical := []string{
		"init", "systemd", "sshd", "SSHD", "dockerd", "containerd",
		"containerd-shim", "kubelet", "chaos-agent", "healtest-c2",
		"c2-server", "zebra", "bgpd", "isisd", "watchfrr",
	}
	// Even a misconfigured host allowlisting every single critical daemon MUST be blocked.
	for _, proc := range critical {
		err := ValidateKillTarget(proc, "SIGTERM", critical)
		if err == nil {
			t.Fatalf("expected hardcoded denylist to reject %q even when allowlisted", proc)
		}
		if !strings.Contains(err.Error(), "denylist") {
			t.Fatalf("expected denylist error for %q, got: %v", proc, err)
		}
	}
}

func TestValidateKillTarget_RejectsBadNamesAndSignals(t *testing.T) {
	allow := []string{"demo-app"}
	badNames := []string{
		"",
		"demo app",
		"/usr/bin/demo-app",
		`..\demo-app`,
		"demo-*",
		"demo-?",
		"demo-[0]",
		"demo-app;rm",
		"demo-app\n",
	}
	for _, name := range badNames {
		if err := ValidateKillTarget(name, "SIGTERM", allow); err == nil {
			t.Errorf("expected invalid process name %q to be rejected", name)
		}
	}

	badSignals := []string{
		"SIGHUP",
		"SIGINT",
		"9",
		"9; rm -rf",
		"SIGTERM ",
		"SIGKILL\n",
	}
	for _, sig := range badSignals {
		if err := ValidateKillTarget("demo-app", sig, allow); err == nil {
			t.Errorf("expected invalid signal %q to be rejected", sig)
		}
	}

	if err := ValidateKillTarget("demo-app", "", allow); err != nil {
		t.Fatalf("expected empty signal to default cleanly to SIGTERM, got %v", err)
	}
	if err := ValidateKillTarget("demo-app", "SIGKILL", allow); err != nil {
		t.Fatalf("expected SIGKILL to be accepted, got %v", err)
	}
}

func TestKillAllowlistedProcess_RespectsDenylistAndPID1SelfParent(t *testing.T) {
	var sent []recordedSignal
	signaler := func(pid int, sig syscall.Signal) error {
		sent = append(sent, recordedSignal{pid: pid, sig: sig})
		return nil
	}

	lister := mockProcessLister{
		procs: []ProcessInfo{
			{PID: 1, Comm: "demo-app", CmdlineBase: "demo-app"},
			{PID: 100, Comm: "demo-app", CmdlineBase: "demo-app"}, // self
			{PID: 50, Comm: "demo-app", CmdlineBase: "demo-app"},  // ppid
			{PID: 201, Comm: "sshd", CmdlineBase: "sshd"},
			{PID: 202, Comm: "demo-app", CmdlineBase: "sshd"},     // disguised comm
			{PID: 301, Comm: "demo-app", CmdlineBase: "demo-app"}, // legitimate match
			{PID: 302, Comm: "demo-app", CmdlineBase: "demo-app"}, // legitimate match
		},
	}

	// 1. Default empty allowlist sends zero signals.
	if _, err := KillAllowlistedProcessWithSelf("demo-app", "SIGTERM", nil, 100, 50, lister, signaler); err == nil {
		t.Fatal("expected fail-closed error when allowlist is empty")
	}
	if len(sent) != 0 {
		t.Fatalf("expected 0 signals on empty allowlist, got %+v", sent)
	}

	// 2. Misconfigured host allowlisting sshd & systemd sends zero signals.
	misconfigured := []string{"sshd", "systemd", "init", "demo-app"}
	for _, blocked := range []string{"sshd", "systemd", "init"} {
		if _, err := KillAllowlistedProcessWithSelf(blocked, "SIGKILL", misconfigured, 100, 50, lister, signaler); err == nil {
			t.Fatalf("expected denylist error for %q", blocked)
		}
	}
	if len(sent) != 0 {
		t.Fatalf("expected 0 signals for denied daemons, got %+v", sent)
	}

	// 3. Allowlisted target receives exact SIGTERM only on safe PIDs (301, 302), skipping PID 1, self (100), parent (50), and disguised sshd (202).
	outcome, err := KillAllowlistedProcessWithSelf("demo-app", "", []string{"demo-app"}, 100, 50, lister, signaler)
	if err != nil {
		t.Fatalf("KillAllowlistedProcessWithSelf failed: %v", err)
	}
	if outcome.Signal != "SIGTERM" {
		t.Fatalf("expected default signal SIGTERM, got %q", outcome.Signal)
	}
	want := []recordedSignal{
		{pid: 301, sig: syscall.SIGTERM},
		{pid: 302, sig: syscall.SIGTERM},
	}
	if !reflect.DeepEqual(sent, want) {
		t.Fatalf("signal dispatch mismatch:\n got: %+v\nwant: %+v", sent, want)
	}
	if outcome.SkippedPIDs != 3 {
		t.Fatalf("expected 3 skipped protected PIDs (1, self, ppid), got %d", outcome.SkippedPIDs)
	}

	// 4. SIGKILL dispatches exact syscall.SIGKILL.
	sent = nil
	outcome, err = KillAllowlistedProcessWithSelf("demo-app", "SIGKILL", []string{"demo-app"}, 100, 50, lister, signaler)
	if err != nil {
		t.Fatalf("SIGKILL failed: %v", err)
	}
	if outcome.Signal != "SIGKILL" || len(sent) != 2 || sent[0].sig != syscall.SIGKILL || sent[1].sig != syscall.SIGKILL {
		t.Fatalf("unexpected SIGKILL dispatch: outcome=%+v sent=%+v", outcome, sent)
	}
}

func TestProcFSLister_ReadsSyntheticProcTree(t *testing.T) {
	procRoot := t.TempDir()
	pidDir := filepath.Join(procRoot, "4242")
	if err := os.MkdirAll(pidDir, 0o750); err != nil {
		t.Fatalf("mkdir synthetic proc: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "comm"), []byte("demo-app\n"), 0o600); err != nil {
		t.Fatalf("write comm: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "cmdline"), []byte("/usr/local/bin/demo-app\x00--port=8080\x00"), 0o600); err != nil {
		t.Fatalf("write cmdline: %v", err)
	}
	// Non-numeric directory must be skipped cleanly.
	_ = os.MkdirAll(filepath.Join(procRoot, "self"), 0o750)

	procs, err := (ProcFSLister{ProcRoot: procRoot}).List()
	if err != nil {
		t.Fatalf("ProcFSLister.List failed: %v", err)
	}
	if len(procs) != 1 || procs[0].PID != 4242 || procs[0].Comm != "demo-app" || procs[0].CmdlineBase != "demo-app" {
		t.Fatalf("unexpected synthetic proc list: %+v", procs)
	}
}
