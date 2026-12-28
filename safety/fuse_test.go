package safety

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HealTest/chaos-agent/pkg/protocol"
)

func TestSafetyFuseTimerExpirationRollback(t *testing.T) {
	var rollbackCount atomic.Int32
	ackCh := make(chan protocol.RollbackAck, 4)

	mgr := NewSafetyFuseManager(Config{
		AgentID:     "edge-1",
		DefaultFuse: 60 * time.Millisecond,
		SendAck: func(ack protocol.RollbackAck) error {
			ackCh <- ack
			return nil
		},
	})
	mgr.RegisterCleanup("network", func() error {
		rollbackCount.Add(1)
		return nil
	})

	dur := mgr.Arm("inject_latency", "cmd-42", 0)
	if dur != 60*time.Millisecond {
		t.Fatalf("expected default fuse 60ms, got %v", dur)
	}
	if !mgr.HasActiveFaults() {
		t.Fatal("expected active fault after Arm")
	}

	select {
	case ack := <-ackCh:
		if ack.Type != protocol.FrameRollbackAck {
			t.Fatalf("expected type %q, got %q", protocol.FrameRollbackAck, ack.Type)
		}
		if ack.Reason != ReasonFuseExpired {
			t.Fatalf("expected reason %q, got %q", ReasonFuseExpired, ack.Reason)
		}
		if ack.CommandID != "cmd-42" {
			t.Fatalf("expected command_id cmd-42, got %q", ack.CommandID)
		}
		if !ack.Success {
			t.Fatalf("expected success=true, got err=%q", ack.Error)
		}
		if len(ack.ClearedActions) != 1 || ack.ClearedActions[0] != "inject_latency" {
			t.Fatalf("unexpected cleared actions: %v", ack.ClearedActions)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for fuse_expired RollbackAck")
	}

	if rollbackCount.Load() != 1 {
		t.Fatalf("expected cleanup hook to run once, ran %d times", rollbackCount.Load())
	}
	if mgr.HasActiveFaults() {
		t.Fatal("expected zero active faults after expiration rollback")
	}
}

func TestSafetyFuseDisconnectDeadMansSwitchQueuesAck(t *testing.T) {
	var rollbackCount atomic.Int32
	done := make(chan struct{}, 1)

	mgr := NewSafetyFuseManager(Config{
		AgentID:            "edge-2",
		DefaultFuse:        5 * time.Second,
		DisconnectRollback: 50 * time.Millisecond,
		SendAck: func(protocol.RollbackAck) error {
			return errors.New("c2 disconnected")
		},
	})
	mgr.RegisterCleanup("network", func() error {
		rollbackCount.Add(1)
		select {
		case done <- struct{}{}:
		default:
		}
		return nil
	})

	mgr.Arm("drop_all_traffic", "cmd-99", 0)
	mgr.OnC2Disconnected()

	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for c2_disconnected rollback")
	}

	// Wait briefly for emitAck to finish queuing
	deadline := time.Now().Add(500 * time.Millisecond)
	var pending []protocol.RollbackAck
	for time.Now().Before(deadline) {
		pending = mgr.DrainPendingAcks()
		if len(pending) > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	if len(pending) != 1 {
		t.Fatalf("expected 1 queued RollbackAck, got %d", len(pending))
	}
	if pending[0].Reason != ReasonC2Disconnected {
		t.Fatalf("expected reason %q, got %q", ReasonC2Disconnected, pending[0].Reason)
	}
	if rollbackCount.Load() != 1 {
		t.Fatalf("expected 1 cleanup invocation, got %d", rollbackCount.Load())
	}
}

func TestSafetyFuseReconnectCancelsDisconnectTimer(t *testing.T) {
	var rollbackCount atomic.Int32

	mgr := NewSafetyFuseManager(Config{
		AgentID:            "edge-3",
		DefaultFuse:        5 * time.Second,
		DisconnectRollback: 80 * time.Millisecond,
	})
	mgr.RegisterCleanup("network", func() error {
		rollbackCount.Add(1)
		return nil
	})

	mgr.Arm("add_latency", "cmd-1", 0)
	mgr.OnC2Disconnected()
	time.Sleep(20 * time.Millisecond)
	mgr.OnC2Reconnected()
	time.Sleep(110 * time.Millisecond)

	if rollbackCount.Load() != 0 {
		t.Fatalf("expected no rollback after fast reconnect, got %d", rollbackCount.Load())
	}
	if !mgr.HasActiveFaults() {
		t.Fatal("expected fault to stay active after reconnect within window")
	}
	// Clean up timer
	mgr.RollbackAll(ReasonSignalShutdown)
}

func TestSafetyFuseManualClearCancelsPendingTimers(t *testing.T) {
	var rollbackCount atomic.Int32
	ackCh := make(chan protocol.RollbackAck, 4)

	mgr := NewSafetyFuseManager(Config{
		AgentID:     "edge-4",
		DefaultFuse: 80 * time.Millisecond,
		SendAck: func(ack protocol.RollbackAck) error {
			ackCh <- ack
			return nil
		},
	})
	mgr.RegisterCleanup("network", func() error {
		rollbackCount.Add(1)
		return nil
	})

	mgr.Arm("inject_latency", "cmd-7", 0)
	clearedAll := mgr.ClearActions("cmd-8", "inject_latency")
	if !clearedAll {
		t.Fatal("expected ClearActions to report all faults cleared")
	}

	// Wait past original fuse expiration to prove timer was canceled
	time.Sleep(130 * time.Millisecond)

	if rollbackCount.Load() != 0 {
		t.Fatalf("expected canceled timer not to invoke cleanup hook, got %d", rollbackCount.Load())
	}

	select {
	case ack := <-ackCh:
		if ack.Reason != ReasonOperatorRestore {
			t.Fatalf("expected reason %q, got %q", ReasonOperatorRestore, ack.Reason)
		}
		if ack.CommandID != "cmd-8" {
			t.Fatalf("expected command_id cmd-8, got %q", ack.CommandID)
		}
	default:
		t.Fatal("expected operator_restore RollbackAck on manual clear")
	}
}

func TestSafetyFuseIdempotentConcurrentRollback(t *testing.T) {
	var rollbackCount atomic.Int32
	var ackCount atomic.Int32

	mgr := NewSafetyFuseManager(Config{
		AgentID:     "edge-5",
		DefaultFuse: 5 * time.Second,
		SendAck: func(protocol.RollbackAck) error {
			ackCount.Add(1)
			return nil
		},
	})
	mgr.RegisterCleanup("network", func() error {
		time.Sleep(10 * time.Millisecond)
		rollbackCount.Add(1)
		return nil
	})

	mgr.Arm("packet_loss", "cmd-55", 0)

	var wg sync.WaitGroup
	var executed atomic.Int32
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if mgr.RollbackAll(ReasonSignalShutdown) {
				executed.Add(1)
			}
		}()
	}
	wg.Wait()

	// Second sequential call must also be a no-op
	if mgr.RollbackAll(ReasonFuseExpired) {
		t.Fatal("expected sequential second RollbackAll to be an idempotent no-op")
	}

	if executed.Load() != 1 {
		t.Fatalf("expected exactly 1 rollback execution, got %d", executed.Load())
	}
	if rollbackCount.Load() != 1 {
		t.Fatalf("expected cleanup hook to run once, got %d", rollbackCount.Load())
	}
	if ackCount.Load() != 1 {
		t.Fatalf("expected 1 RollbackAck, got %d", ackCount.Load())
	}
}

func TestSafetyFuseUnboundedGuardAndStartupCleanup(t *testing.T) {
	// Without AllowUnbounded, DefaultFuse=0 must fail closed to 15s
	safeMgr := NewSafetyFuseManager(Config{
		AgentID:        "edge-safe",
		DefaultFuse:    0,
		AllowUnbounded: false,
	})
	if dur := safeMgr.Arm("add_latency", "", 0); dur != DefaultSafetyFuseDuration {
		t.Fatalf("expected fail-closed 15s fuse, got %v", dur)
	}
	safeMgr.RollbackAll(ReasonOperatorRestore)

	// With AllowUnbounded=true and DefaultFuse=0, duration_sec=0 is unbounded
	unboundedMgr := NewSafetyFuseManager(Config{
		AgentID:        "edge-unbounded",
		DefaultFuse:    0,
		AllowUnbounded: true,
	})
	if dur := unboundedMgr.Arm("add_latency", "", 0); dur != 0 {
		t.Fatalf("expected unbounded (0) fuse when authorized, got %v", dur)
	}
	// Explicit command duration_sec still enforces a bounded fuse
	if dur := unboundedMgr.Arm("add_latency", "", 5); dur != 5*time.Second {
		t.Fatalf("expected explicit 5s fuse, got %v", dur)
	}
	unboundedMgr.RollbackAll(ReasonOperatorRestore)

	// Startup orphan cleanup runs unconditionally and queues startup_orphan_cleanup ack
	var cleaned atomic.Int32
	startupMgr := NewSafetyFuseManager(Config{AgentID: "edge-startup"})
	startupMgr.RegisterCleanup("network", func() error {
		cleaned.Add(1)
		return nil
	})
	if !startupMgr.RunStartupCleanup() {
		t.Fatal("expected RunStartupCleanup to execute")
	}
	if cleaned.Load() != 1 {
		t.Fatalf("expected startup cleanup hook to run once, got %d", cleaned.Load())
	}
	acks := startupMgr.DrainPendingAcks()
	if len(acks) != 1 || acks[0].Reason != ReasonStartupOrphanCleanup {
		t.Fatalf("expected 1 startup_orphan_cleanup ack, got %+v", acks)
	}
}
