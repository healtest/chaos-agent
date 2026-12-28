package host

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// Hardcoded immutable denylist of critical system, container, control-plane,
// and routing daemons that chaos-agent will NEVER terminate regardless of config.
var immutableDeniedProcesses = map[string]struct{}{
	"init":            {},
	"systemd":         {},
	"sshd":            {},
	"dockerd":         {},
	"containerd":      {},
	"containerd-shim": {},
	"kubelet":         {},
	"chaos-agent":     {},
	"healtest-c2":     {},
	"c2-server":       {},
	"zebra":           {},
	"bgpd":            {},
	"isisd":           {},
	"watchfrr":        {},
}

// ProcessInfo represents a discovered Linux process from /proc.
type ProcessInfo struct {
	PID         int
	Comm        string
	CmdlineBase string
}

// ProcessLister enumerates running processes (mockable for unit tests).
type ProcessLister interface {
	List() ([]ProcessInfo, error)
}

// Signaler sends a POSIX signal to a PID (mockable for unit tests).
type Signaler func(pid int, sig syscall.Signal) error

// KillOutcome summarizes the result of a process termination request.
type KillOutcome struct {
	ProcessName  string
	Signal       string
	KilledPIDs   []int
	SkippedPIDs  int
	DeniedReason string
}

// ProcFSLister scans a Linux procfs root (default "/proc") in pure Go.
type ProcFSLister struct {
	ProcRoot string
}

// List inspects numeric /proc/<pid> directories and extracts comm and cmdline[0] basename.
func (l ProcFSLister) List() ([]ProcessInfo, error) {
	root := l.ProcRoot
	if root == "" {
		root = "/proc"
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", root, err)
	}
	procs := make([]ProcessInfo, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, convErr := strconv.Atoi(entry.Name())
		if convErr != nil || pid <= 0 {
			continue
		}
		commBytes, commErr := os.ReadFile(filepath.Join(root, entry.Name(), "comm"))
		if commErr != nil {
			continue
		}
		comm := strings.TrimSpace(string(commBytes))
		var cmdBase string
		if cmdBytes, cmdErr := os.ReadFile(filepath.Join(root, entry.Name(), "cmdline")); cmdErr == nil && len(cmdBytes) > 0 {
			if idx := bytes.IndexByte(cmdBytes, 0); idx >= 0 {
				cmdBytes = cmdBytes[:idx]
			}
			firstArg := strings.TrimSpace(string(cmdBytes))
			if firstArg != "" {
				cmdBase = path.Base(strings.ReplaceAll(firstArg, `\`, "/"))
			}
		}
		procs = append(procs, ProcessInfo{
			PID:         pid,
			Comm:        comm,
			CmdlineBase: cmdBase,
		})
	}
	return procs, nil
}

// IsDeniedProcessName reports whether a process name matches the hardcoded
// immutable critical-daemon denylist (case-insensitive exact or basename match).
func IsDeniedProcessName(name string) bool {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return false
	}
	normalized := strings.ToLower(trimmed)
	if _, denied := immutableDeniedProcesses[normalized]; denied {
		return true
	}
	base := strings.ToLower(path.Base(strings.ReplaceAll(normalized, `\`, "/")))
	_, denied := immutableDeniedProcesses[base]
	return denied
}

// ParseKillSignal validates and resolves the requested signal ("SIGTERM" default or "SIGKILL").
func ParseKillSignal(signal string) (syscall.Signal, string, error) {
	if signal == "" {
		return syscall.SIGTERM, "SIGTERM", nil
	}
	if strings.ContainsAny(signal, " \t\r\n") {
		return 0, "", fmt.Errorf("invalid signal %q: whitespace not allowed", signal)
	}
	switch strings.ToUpper(signal) {
	case "SIGTERM":
		return syscall.SIGTERM, "SIGTERM", nil
	case "SIGKILL":
		return syscall.SIGKILL, "SIGKILL", nil
	default:
		return 0, "", fmt.Errorf("unsupported signal %q: only SIGTERM or SIGKILL allowed", signal)
	}
}

// ValidateKillTarget enforces input sanitization, signal validation, hardcoded
// critical-daemon denylist protection, and fail-closed local allowlist matching.
func ValidateKillTarget(name, signal string, allowlist []string) error {
	if name == "" {
		return errors.New("process name is required")
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c <= 0x20 || c == 0x7f {
			return fmt.Errorf("invalid process name %q: whitespace and control characters are not allowed", name)
		}
		switch c {
		case '/', '\\', '*', '?', '[', ']', ';', '|', '&', '$', '`', '\'', '"', '(', ')', '<', '>':
			return fmt.Errorf("invalid process name %q: path separators, wildcards, and shell metacharacters are not allowed", name)
		}
	}

	if _, _, err := ParseKillSignal(signal); err != nil {
		return err
	}

	// Hardcoded immutable denylist takes absolute precedence over local config.
	if IsDeniedProcessName(name) {
		return fmt.Errorf("process %q is unconditionally blocked by the hardcoded critical-process denylist", name)
	}

	// Fail closed when local allowlist is empty or does not contain an exact match.
	if len(allowlist) == 0 {
		return fmt.Errorf("process termination denied (fail-closed): local allowed_kill_processes allowlist is empty")
	}
	for _, entry := range allowlist {
		if strings.TrimSpace(entry) == name {
			return nil
		}
	}
	return fmt.Errorf("process %q is not in the local allowed_kill_processes allowlist", name)
}

// KillAllowlistedProcess validates the target against the denylist & local
// allowlist, scans running processes via lister, and signals matching PIDs
// while unconditionally skipping PID <= 1, self, and parent PID.
func KillAllowlistedProcess(name, signal string, allowlist []string, lister ProcessLister, signaler Signaler) (KillOutcome, error) {
	return KillAllowlistedProcessWithSelf(name, signal, allowlist, os.Getpid(), os.Getppid(), lister, signaler)
}

// KillAllowlistedProcessWithSelf is identical to KillAllowlistedProcess with
// explicit self and parent PIDs for deterministic unit testing.
func KillAllowlistedProcessWithSelf(name, signal string, allowlist []string, selfPID, parentPID int, lister ProcessLister, signaler Signaler) (KillOutcome, error) {
	outcome := KillOutcome{
		ProcessName: name,
	}

	if err := ValidateKillTarget(name, signal, allowlist); err != nil {
		outcome.DeniedReason = err.Error()
		return outcome, err
	}

	sig, sigName, err := ParseKillSignal(signal)
	if err != nil {
		outcome.DeniedReason = err.Error()
		return outcome, err
	}
	outcome.Signal = sigName

	if lister == nil {
		lister = ProcFSLister{ProcRoot: "/proc"}
	}
	if signaler == nil {
		signaler = syscall.Kill
	}

	procs, err := lister.List()
	if err != nil {
		return outcome, err
	}

	var sigErrs []string
	for _, p := range procs {
		if p.PID <= 1 || p.PID == selfPID || p.PID == parentPID {
			if p.Comm == name || (p.CmdlineBase != "" && p.CmdlineBase == name) {
				outcome.SkippedPIDs++
			}
			continue
		}
		// Defense-in-depth: never signal any process whose comm or cmdline basename is denied.
		if IsDeniedProcessName(p.Comm) || (p.CmdlineBase != "" && IsDeniedProcessName(p.CmdlineBase)) {
			continue
		}
		if p.Comm != name && (p.CmdlineBase == "" || p.CmdlineBase != name) {
			continue
		}
		if err := signaler(p.PID, sig); err != nil {
			if errors.Is(err, syscall.ESRCH) {
				continue
			}
			sigErrs = append(sigErrs, fmt.Sprintf("pid %d: %v", p.PID, err))
			continue
		}
		outcome.KilledPIDs = append(outcome.KilledPIDs, p.PID)
	}

	if len(sigErrs) > 0 {
		return outcome, fmt.Errorf("failed to signal one or more %q PIDs: %s", name, strings.Join(sigErrs, "; "))
	}
	return outcome, nil
}
