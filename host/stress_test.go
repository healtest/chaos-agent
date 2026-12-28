package host

import (
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
)

func TestStressManager_CPUClampAndLifecycle(t *testing.T) {
	sm := NewStressManager()
	sm.numCPUFn = func() int { return 4 }

	tests := []struct {
		name        string
		inWorkers   int
		inLoadPct   int
		wantWorkers int
		wantLoadPct int
	}{
		{name: "defaults on zero", inWorkers: 0, inLoadPct: 0, wantWorkers: 4, wantLoadPct: DefaultCPULoadPct},
		{name: "clamp high workers and load", inWorkers: 64, inLoadPct: 100, wantWorkers: 4, wantLoadPct: MaxCPULoadPct},
		{name: "clamp low load", inWorkers: 2, inLoadPct: 3, wantWorkers: 2, wantLoadPct: MinCPULoadPct},
		{name: "negative inputs use defaults", inWorkers: -2, inLoadPct: -5, wantWorkers: 4, wantLoadPct: DefaultCPULoadPct},
		{name: "explicit valid values", inWorkers: 2, inLoadPct: 70, wantWorkers: 2, wantLoadPct: 70},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			runtime.GC()
			baseGoroutines := runtime.NumGoroutine()

			gotWorkers, gotLoad := sm.StartCPU(tc.inWorkers, tc.inLoadPct)
			if gotWorkers != tc.wantWorkers || gotLoad != tc.wantLoadPct {
				sm.StopCPU()
				t.Fatalf("StartCPU(%d, %d) = (%d, %d), want (%d, %d)",
					tc.inWorkers, tc.inLoadPct, gotWorkers, gotLoad, tc.wantWorkers, tc.wantLoadPct)
			}

			// Allow workers to enter the duty-cycle loop briefly.
			time.Sleep(25 * time.Millisecond)

			stopStart := time.Now()
			sm.StopCPU()
			stopElapsed := time.Since(stopStart)
			if stopElapsed > 250*time.Millisecond {
				t.Fatalf("StopCPU took %v, expected <= 250ms", stopElapsed)
			}

			// Verify zero goroutine leaks (allow tiny runtime variance for GC/finalizer).
			deadline := time.Now().Add(200 * time.Millisecond)
			for time.Now().Before(deadline) {
				if runtime.NumGoroutine() <= baseGoroutines+1 {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if after := runtime.NumGoroutine(); after > baseGoroutines+1 {
				t.Fatalf("possible goroutine leak: before=%d after=%d", baseGoroutines, after)
			}
		})
	}
}

func TestReadAvailableMemory_CgroupAndProcMeminfo(t *testing.T) {
	const MiB = 1024 * 1024

	tests := []struct {
		name      string
		cgV2Max   string
		cgV2Cur   string
		cgV1Limit string
		cgV1Usage string
		meminfo   string
		wantBytes int64
		wantErr   bool
	}{
		{
			name:      "cgroup v2 finite limit tighter than host",
			cgV2Max:   "536870912\n", // 512 MiB
			cgV2Cur:   "33554432\n",  // 32 MiB
			meminfo:   "MemTotal: 4194304 kB\nMemAvailable: 2097152 kB\n",
			wantBytes: 480 * MiB,
		},
		{
			name:      "cgroup v2 max falls back to host MemAvailable",
			cgV2Max:   "max\n",
			meminfo:   "MemTotal: 4194304 kB\nMemAvailable: 1048576 kB\n",
			wantBytes: 1024 * MiB,
		},
		{
			name:      "cgroup v2 limit higher than host MemAvailable uses host",
			cgV2Max:   "4294967296\n", // 4 GiB
			cgV2Cur:   "0\n",
			meminfo:   "MemTotal: 4194304 kB\nMemAvailable: 524288 kB\n",
			wantBytes: 512 * MiB,
		},
		{
			name:      "cgroup v2 exhausted returns 0",
			cgV2Max:   "268435456\n",
			cgV2Cur:   "268435456\n",
			meminfo:   "MemTotal: 4194304 kB\nMemAvailable: 2097152 kB\n",
			wantBytes: 0,
		},
		{
			name:      "cgroup v1 finite limit with usage",
			cgV1Limit: "268435456\n", // 256 MiB
			cgV1Usage: "20971520\n",  // 20 MiB
			meminfo:   "MemTotal: 4194304 kB\nMemAvailable: 2097152 kB\n",
			wantBytes: 236 * MiB,
		},
		{
			name:      "cgroup v1 unlimited sentinel falls back to MemAvailable",
			cgV1Limit: "9223372036854771712\n",
			cgV1Usage: "10485760\n",
			meminfo:   "MemTotal: 4194304 kB\nMemAvailable: 1572864 kB\n",
			wantBytes: 1536 * MiB,
		},
		{
			name:      "meminfo without MemAvailable falls back to MemTotal",
			meminfo:   "MemTotal: 524288 kB\nMemFree: 102400 kB\n",
			wantBytes: 512 * MiB,
		},
		{
			name:    "missing all sources returns error",
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeIfSet := func(name, content string) string {
				p := filepath.Join(dir, name)
				if content != "" {
					if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
						t.Fatalf("write %s: %v", name, err)
					}
				}
				return p
			}

			got, err := readAvailableMemory(
				writeIfSet("cg2_max", tc.cgV2Max),
				writeIfSet("cg2_cur", tc.cgV2Cur),
				writeIfSet("cg1_limit", tc.cgV1Limit),
				writeIfSet("cg1_usage", tc.cgV1Usage),
				writeIfSet("meminfo", tc.meminfo),
			)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %d bytes", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.wantBytes {
				t.Fatalf("readAvailableMemory() = %d, want %d", got, tc.wantBytes)
			}
		})
	}
}

func TestStressManager_MemoryCapAndRelease(t *testing.T) {
	const MiB = 1024 * 1024

	// Simulate 40 MiB available RAM so tests run fast and stay lightweight.
	sm := NewStressManager()
	sm.availMemFn = func() (int64, error) { return 40 * MiB, nil }
	t.Cleanup(func() { _ = sm.StopAll() })

	// 1. Unsafe 99% request must clamp strictly to <= 85% (34 MiB).
	targetBytes, err := sm.StartMemory(0, 99)
	if err != nil {
		t.Fatalf("StartMemory(0, 99) unexpected error: %v", err)
	}
	wantCap := int64(34 * MiB) // 85% of 40 MiB
	if targetBytes != wantCap {
		t.Fatalf("expected clamped 85%% cap %d bytes, got %d bytes", wantCap, targetBytes)
	}

	sm.memMu.Lock()
	ready := sm.memReady
	sm.memMu.Unlock()
	select {
	case <-ready:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for memory allocation to complete")
	}

	if got := sm.AllocatedMemoryBytes(); got != wantCap {
		t.Fatalf("expected AllocatedMemoryBytes=%d, got %d", wantCap, got)
	}

	sm.StopMemory()
	if got := sm.AllocatedMemoryBytes(); got != 0 {
		t.Fatalf("expected AllocatedMemoryBytes=0 after StopMemory, got %d", got)
	}
	if got := sm.TargetMemoryBytes(); got != 0 {
		t.Fatalf("expected TargetMemoryBytes=0 after StopMemory, got %d", got)
	}

	// 2. Oversized memMB request must also clamp to <= 85% cap without overflow.
	targetBytes, err = sm.StartMemory(math.MaxInt, 0)
	if err != nil {
		t.Fatalf("StartMemory(MaxInt, 0) unexpected error: %v", err)
	}
	if targetBytes != wantCap {
		t.Fatalf("expected clamped cap %d bytes, got %d", wantCap, targetBytes)
	}
	sm.StopMemory()

	// 3. Passing both memMB and memPct uses the smaller safe limit.
	targetBytes, err = sm.StartMemory(8, 50) // 8 MiB vs 20 MiB
	if err != nil {
		t.Fatalf("StartMemory(8, 50) unexpected error: %v", err)
	}
	if targetBytes != 8*MiB {
		t.Fatalf("expected min(8 MiB, 50%%) = %d, got %d", 8*MiB, targetBytes)
	}
	sm.StopMemory()

	// 4. Invalid inputs must be rejected cleanly.
	for _, invalid := range [][2]int{{0, 0}, {-1, 0}, {0, -10}, {-4, 50}} {
		if _, err := sm.StartMemory(invalid[0], invalid[1]); err == nil {
			t.Fatalf("expected error for invalid StartMemory(%d, %d)", invalid[0], invalid[1])
		}
	}

	// 5. Exhausted memory headroom must be rejected cleanly.
	sm.availMemFn = func() (int64, error) { return 0, nil }
	if _, err := sm.StartMemory(4, 0); err == nil {
		t.Fatal("expected error when available memory headroom is 0")
	}
}

func TestStressManager_ConcurrentStartStopRace(t *testing.T) {
	const MiB = 1024 * 1024
	sm := NewStressManager()
	sm.availMemFn = func() (int64, error) { return 32 * MiB, nil }
	sm.numCPUFn = func() int { return 2 }

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				if id%2 == 0 {
					sm.StartCPU(1, 30)
					time.Sleep(5 * time.Millisecond)
					sm.StopCPU()
				} else {
					_, _ = sm.StartMemory(4, 0)
					time.Sleep(5 * time.Millisecond)
					sm.StopMemory()
				}
				if j == 2 {
					_ = sm.StopAll()
				}
			}
		}(i)
	}
	wg.Wait()

	if err := sm.StopAll(); err != nil {
		t.Fatalf("StopAll failed: %v", err)
	}
	if got := sm.AllocatedMemoryBytes(); got != 0 {
		t.Fatalf("expected 0 allocated bytes after StopAll, got %d", got)
	}
}

func TestDefaultAvailableMemory_LiveLinux(t *testing.T) {
	avail, err := defaultAvailableMemory()
	if err != nil {
		t.Fatalf("defaultAvailableMemory() on live Linux failed: %v", err)
	}
	if avail <= 0 {
		t.Fatalf("expected positive available memory, got %d", avail)
	}
}
