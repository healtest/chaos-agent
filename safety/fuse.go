// Package safety implements the autonomous agent-side dead-man's switch safety
// fuse, C2-disconnect auto-rollback, and extensible cleanup hook registry.
package safety

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/HealTest/chaos-agent/pkg/protocol"
)

// DefaultSafetyFuseDuration is the fallback auto-rollback window when a fault
// command omits duration_sec or when unbounded faults are not authorized.
const DefaultSafetyFuseDuration = 15 * time.Second

// DefaultDisconnectRollbackDuration is the fallback dead-man's switch window
// when the C2 WebSocket drops while a fault is active.
const DefaultDisconnectRollbackDuration = 15 * time.Second

const maxPendingAcks = 64

// Canonical RollbackAck reason values emitted by SafetyFuseManager.
const (
	ReasonFuseExpired          = "fuse_expired"
	ReasonC2Disconnected       = "c2_disconnected"
	ReasonSignalShutdown       = "signal_shutdown"
	ReasonStartupOrphanCleanup = "startup_orphan_cleanup"
	ReasonOperatorRestore      = "operator_restore"
)

// CleanupHook restores a fault subsystem (network, host, L7, K8s) to a clean state.
type CleanupHook func() error

// AckSender attempts to send a RollbackAck frame over the active C2 connection.
// Returning a non-nil error causes the ack to be queued until reconnection.
type AckSender func(protocol.RollbackAck) error

// Config configures a SafetyFuseManager instance.
type Config struct {
	AgentID            string
	DefaultFuse        time.Duration
	DisconnectRollback time.Duration
	AllowUnbounded     bool
	SendAck            AckSender
}

type namedHook struct {
	name string
	fn   CleanupHook
}

// SafetyFuseManager coordinates active fault tracking, autonomous expiration
// and C2-disconnect rollback timers, extensible cleanup hooks, and RollbackAck
// delivery/queuing in a concurrency-safe manner.
type SafetyFuseManager struct {
	cleanupMu sync.Mutex
	mu        sync.Mutex

	agentID            string
	defaultFuse        time.Duration
	disconnectRollback time.Duration
	allowUnbounded     bool
	sendAck            AckSender

	hooks           []namedHook
	activeActions   map[string]struct{}
	lastCommandID   string
	faultTimer      *time.Timer
	faultDeadline   time.Time
	disconnectTimer *time.Timer
	disconnected    bool
	timerGen        uint64
	pendingAcks     []protocol.RollbackAck
}

// NewSafetyFuseManager constructs a SafetyFuseManager with safe defaults.
// When AllowUnbounded is false, a non-positive DefaultFuse falls back to 15s.
func NewSafetyFuseManager(cfg Config) *SafetyFuseManager {
	defaultFuse := cfg.DefaultFuse
	if defaultFuse < 0 || (defaultFuse == 0 && !cfg.AllowUnbounded) {
		defaultFuse = DefaultSafetyFuseDuration
	}
	disconnectRollback := cfg.DisconnectRollback
	if disconnectRollback <= 0 {
		disconnectRollback = DefaultDisconnectRollbackDuration
	}

	return &SafetyFuseManager{
		agentID:            strings.TrimSpace(cfg.AgentID),
		defaultFuse:        defaultFuse,
		disconnectRollback: disconnectRollback,
		allowUnbounded:     cfg.AllowUnbounded,
		sendAck:            cfg.SendAck,
		activeActions:      make(map[string]struct{}),
	}
}

// RegisterCleanup registers (or replaces) a named cleanup hook executed on rollback.
func (m *SafetyFuseManager) RegisterCleanup(name string, fn CleanupHook) {
	if fn == nil {
		return
	}
	cleanName := strings.TrimSpace(name)
	if cleanName == "" {
		cleanName = "unnamed"
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.hooks {
		if m.hooks[i].name == cleanName {
			m.hooks[i].fn = fn
			return
		}
	}
	m.hooks = append(m.hooks, namedHook{name: cleanName, fn: fn})
}

// SetAckSender updates the live RollbackAck sender callback.
func (m *SafetyFuseManager) SetAckSender(fn AckSender) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sendAck = fn
}

// HasActiveFaults reports whether at least one fault is currently active.
func (m *SafetyFuseManager) HasActiveFaults() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.activeActions) > 0
}

// ActiveActions returns a sorted snapshot of currently active fault actions.
func (m *SafetyFuseManager) ActiveActions() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return sortedActionKeys(m.activeActions)
}

// Arm records a destructive fault as active and arms/resets the autonomous
// rollback timer. Returns the effective fuse duration (0 if unbounded).
func (m *SafetyFuseManager) Arm(action, commandID string, durationSec int) time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()

	cleanAction := strings.TrimSpace(action)
	if cleanAction == "" {
		cleanAction = "unknown_fault"
	}
	m.activeActions[cleanAction] = struct{}{}
	if commandID != "" {
		m.lastCommandID = commandID
	}

	dur := m.resolveFuseDurationLocked(durationSec)

	m.timerGen++
	gen := m.timerGen
	m.stopFaultTimerLocked()

	if dur > 0 {
		m.faultDeadline = time.Now().Add(dur)
		m.faultTimer = time.AfterFunc(dur, func() {
			m.rollback(ReasonFuseExpired, "", false, &gen)
		})
	} else {
		m.faultDeadline = time.Time{}
	}

	return dur
}

func (m *SafetyFuseManager) resolveFuseDurationLocked(durationSec int) time.Duration {
	if durationSec > 0 {
		return time.Duration(durationSec) * time.Second
	}
	if m.allowUnbounded && m.defaultFuse == 0 {
		return 0
	}
	if m.defaultFuse > 0 {
		return m.defaultFuse
	}
	return DefaultSafetyFuseDuration
}

// ClearActions removes one or more fault actions cleared explicitly by an
// operator. When no active faults remain, pending timers are canceled and a
// RollbackAck with ReasonOperatorRestore is emitted.
func (m *SafetyFuseManager) ClearActions(commandID string, actions ...string) bool {
	m.mu.Lock()
	if len(m.activeActions) == 0 {
		m.mu.Unlock()
		return false
	}

	var cleared []string
	for _, a := range actions {
		clean := strings.TrimSpace(a)
		if _, ok := m.activeActions[clean]; ok {
			delete(m.activeActions, clean)
			cleared = append(cleared, clean)
		}
	}

	if len(m.activeActions) > 0 {
		m.mu.Unlock()
		return false
	}

	m.timerGen++
	m.stopFaultTimerLocked()
	m.stopDisconnectTimerLocked()
	m.faultDeadline = time.Time{}

	ackCmdID := commandID
	if ackCmdID == "" {
		ackCmdID = m.lastCommandID
	}
	m.lastCommandID = ""
	agentID := m.agentID
	m.mu.Unlock()

	sort.Strings(cleared)
	m.emitAck(protocol.RollbackAck{
		Type:           protocol.FrameRollbackAck,
		AgentID:        agentID,
		CommandID:      ackCmdID,
		Reason:         ReasonOperatorRestore,
		ClearedActions: cleared,
		Success:        true,
		Timestamp:      time.Now().UTC(),
	})
	return true
}

// OnC2Disconnected starts the C2-disconnect dead-man's switch if any fault is
// currently active. If the remaining fault fuse is shorter than the configured
// DisconnectRollback window, rollback triggers when the shorter deadline fires
// (or immediately if already elapsed).
func (m *SafetyFuseManager) OnC2Disconnected() {
	m.mu.Lock()
	m.disconnected = true
	if len(m.activeActions) == 0 {
		m.mu.Unlock()
		return
	}

	wait := m.disconnectRollback
	if !m.faultDeadline.IsZero() {
		remaining := time.Until(m.faultDeadline)
		if remaining <= 0 {
			gen := m.timerGen
			m.stopDisconnectTimerLocked()
			m.mu.Unlock()
			m.rollback(ReasonC2Disconnected, "", false, &gen)
			return
		}
		if remaining < wait {
			wait = remaining
		}
	}

	m.stopDisconnectTimerLocked()
	gen := m.timerGen
	m.disconnectTimer = time.AfterFunc(wait, func() {
		m.rollback(ReasonC2Disconnected, "", false, &gen)
	})
	m.mu.Unlock()
}

// OnC2Reconnected clears the disconnected state and cancels any pending
// disconnect dead-man's switch timer without canceling an active fault fuse.
func (m *SafetyFuseManager) OnC2Reconnected() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.disconnected = false
	m.stopDisconnectTimerLocked()
}

// RollbackAll cancels pending timers, executes all registered cleanup hooks,
// and emits a RollbackAck if any fault was active. Calling RollbackAll again
// after faults are cleared is an idempotent no-op.
func (m *SafetyFuseManager) RollbackAll(reason string) bool {
	return m.rollback(reason, "", false, nil)
}

// OperatorRestore cancels pending timers, unconditionally executes all cleanup
// hooks, and emits a RollbackAck with ReasonOperatorRestore.
func (m *SafetyFuseManager) OperatorRestore(commandID string) bool {
	return m.rollback(ReasonOperatorRestore, commandID, true, nil)
}

// RunStartupCleanup unconditionally executes all registered cleanup hooks to
// clear any rules orphaned by a prior crash and queues a startup RollbackAck.
func (m *SafetyFuseManager) RunStartupCleanup() bool {
	return m.rollback(ReasonStartupOrphanCleanup, "", true, nil)
}

// DrainPendingAcks returns and clears all RollbackAck frames queued while
// disconnected.
func (m *SafetyFuseManager) DrainPendingAcks() []protocol.RollbackAck {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.pendingAcks) == 0 {
		return nil
	}
	out := make([]protocol.RollbackAck, len(m.pendingAcks))
	copy(out, m.pendingAcks)
	m.pendingAcks = nil
	return out
}

// RequeueAck puts an unsent RollbackAck back into the pending queue.
func (m *SafetyFuseManager) RequeueAck(ack protocol.RollbackAck) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.enqueueAckLocked(ack)
}

func (m *SafetyFuseManager) rollback(reason, commandID string, force bool, expectedGen *uint64) bool {
	m.cleanupMu.Lock()
	defer m.cleanupMu.Unlock()

	m.mu.Lock()
	if expectedGen != nil && m.timerGen != *expectedGen {
		m.mu.Unlock()
		return false
	}

	wasActive := len(m.activeActions) > 0
	if !wasActive && !force {
		m.mu.Unlock()
		return false
	}

	cleared := sortedActionKeys(m.activeActions)
	ackCmdID := commandID
	if ackCmdID == "" {
		ackCmdID = m.lastCommandID
	}
	agentID := m.agentID

	hooks := make([]namedHook, len(m.hooks))
	copy(hooks, m.hooks)

	m.timerGen++
	m.stopFaultTimerLocked()
	m.stopDisconnectTimerLocked()
	m.activeActions = make(map[string]struct{})
	m.faultDeadline = time.Time{}
	m.lastCommandID = ""
	m.mu.Unlock()

	var errMsgs []string
	for _, h := range hooks {
		if err := h.fn(); err != nil {
			errMsgs = append(errMsgs, fmt.Sprintf("%s: %v", h.name, err))
		}
	}

	ack := protocol.RollbackAck{
		Type:           protocol.FrameRollbackAck,
		AgentID:        agentID,
		CommandID:      ackCmdID,
		Reason:         reason,
		ClearedActions: cleared,
		Success:        len(errMsgs) == 0,
		Error:          strings.Join(errMsgs, "; "),
		Timestamp:      time.Now().UTC(),
	}
	m.emitAck(ack)
	return true
}

// EmitAck sends a RollbackAck / command status frame via the active C2 session,
// queuing it automatically if the agent is temporarily disconnected.
func (m *SafetyFuseManager) EmitAck(ack protocol.RollbackAck) {
	if ack.Type == "" {
		ack.Type = protocol.FrameRollbackAck
	}
	if ack.AgentID == "" {
		m.mu.Lock()
		ack.AgentID = m.agentID
		m.mu.Unlock()
	}
	if ack.Timestamp.IsZero() {
		ack.Timestamp = time.Now().UTC()
	}
	m.emitAck(ack)
}

func (m *SafetyFuseManager) emitAck(ack protocol.RollbackAck) {
	m.mu.Lock()
	sender := m.sendAck
	m.mu.Unlock()

	if sender != nil {
		if err := sender(ack); err == nil {
			return
		}
	}

	m.mu.Lock()
	m.enqueueAckLocked(ack)
	m.mu.Unlock()
}

func (m *SafetyFuseManager) enqueueAckLocked(ack protocol.RollbackAck) {
	if len(m.pendingAcks) >= maxPendingAcks {
		m.pendingAcks = append(m.pendingAcks[1:], ack)
		return
	}
	m.pendingAcks = append(m.pendingAcks, ack)
}

func (m *SafetyFuseManager) stopFaultTimerLocked() {
	if m.faultTimer != nil {
		m.faultTimer.Stop()
		m.faultTimer = nil
	}
}

func (m *SafetyFuseManager) stopDisconnectTimerLocked() {
	if m.disconnectTimer != nil {
		m.disconnectTimer.Stop()
		m.disconnectTimer = nil
	}
}

func sortedActionKeys(actions map[string]struct{}) []string {
	if len(actions) == 0 {
		return nil
	}
	out := make([]string, 0, len(actions))
	for k := range actions {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
