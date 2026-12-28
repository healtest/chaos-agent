// Package host implements pure-Go host resource chaos primitives (CPU burn,
// capped memory pressure, disk I/O pressure, and safe temp disk fill) wired
// into the agent's autonomous SafetyFuseManager.
package host

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"math"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultCPULoadPct is the default duty cycle when cpu_load_pct is omitted.
	DefaultCPULoadPct = 80
	// MinCPULoadPct and MaxCPULoadPct bound the CPU burn duty cycle.
	MinCPULoadPct = 10
	MaxCPULoadPct = 95
	cpuDutyPeriod = 100 * time.Millisecond

	// MaxMemoryCapPct is the hardcoded immutable ceiling (% of available RAM)
	// that memory stress can never exceed, preventing host-wide OOM freezes.
	MaxMemoryCapPct = 85
	memChunkBytes   = 4 * 1024 * 1024 // 4 MiB chunks
	osPageSize      = 4096            // touch one byte per 4 KiB page for physical RSS

	cgroupV2MaxPath     = "/sys/fs/cgroup/memory.max"
	cgroupV2CurrentPath = "/sys/fs/cgroup/memory.current"
	cgroupV1LimitPath   = "/sys/fs/cgroup/memory/memory.limit_in_bytes"
	cgroupV1UsagePath   = "/sys/fs/cgroup/memory/memory.usage_in_bytes"
	procMeminfoPath     = "/proc/meminfo"

	// Cgroup v1 represents "unlimited" with values near math.MaxInt64 (e.g. 2^63-4096).
	cgroupV1UnlimitedThreshold = int64(1) << 60
)

var cpuSink atomic.Uint64

// StressManager manages pure-Go CPU burn and capped memory pressure workers
// with independent cancellable contexts and clean rollback.
type StressManager struct {
	cpuMu     sync.Mutex
	cpuCancel context.CancelFunc
	cpuWG     *sync.WaitGroup

	memMu             sync.Mutex
	memCancel         context.CancelFunc
	memDone           chan struct{}
	memReady          chan struct{}
	memAllocatedBytes atomic.Int64
	memTargetBytes    atomic.Int64

	availMemFn func() (int64, error)
	numCPUFn   func() int
}

// NewStressManager constructs a StressManager using live Linux memory and CPU metrics.
func NewStressManager() *StressManager {
	return &StressManager{
		availMemFn: defaultAvailableMemory,
		numCPUFn:   runtime.NumCPU,
	}
}

// StartCPU launches duty-cycled CPU burn goroutines. workers is clamped to
// 1..runtime.NumCPU() (default runtime.NumCPU()) and loadPct to 10..95 (default 80).
// Any previously active CPU workers are stopped before starting the new set.
func (m *StressManager) StartCPU(workers, loadPct int) (int, int) {
	maxWorkers := m.numCPUFn()
	if maxWorkers < 1 {
		maxWorkers = 1
	}
	if workers <= 0 || workers > maxWorkers {
		workers = maxWorkers
	}
	if loadPct <= 0 {
		loadPct = DefaultCPULoadPct
	} else if loadPct < MinCPULoadPct {
		loadPct = MinCPULoadPct
	} else if loadPct > MaxCPULoadPct {
		loadPct = MaxCPULoadPct
	}

	m.cpuMu.Lock()
	defer m.cpuMu.Unlock()

	m.stopCPULocked()

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			runCPUWorker(ctx, loadPct)
		}()
	}

	m.cpuCancel = cancel
	m.cpuWG = &wg
	return workers, loadPct
}

// StopCPU cancels active CPU burn workers and waits for all goroutines to exit.
func (m *StressManager) StopCPU() {
	m.cpuMu.Lock()
	defer m.cpuMu.Unlock()
	m.stopCPULocked()
}

func (m *StressManager) stopCPULocked() {
	if m.cpuCancel != nil {
		m.cpuCancel()
		m.cpuCancel = nil
	}
	if m.cpuWG != nil {
		m.cpuWG.Wait()
		m.cpuWG = nil
	}
}

func runCPUWorker(ctx context.Context, loadPct int) {
	busyDur := time.Duration(loadPct) * time.Millisecond
	sleepDur := cpuDutyPeriod - busyDur

	timer := time.NewTimer(0)
	if !timer.Stop() {
		<-timer.C
	}
	defer timer.Stop()

	var acc uint64 = 1
	defer func() {
		cpuSink.Add(acc)
	}()

	for {
		if ctx.Err() != nil {
			return
		}
		busyEnd := time.Now().Add(busyDur)
		for time.Now().Before(busyEnd) {
			for i := 0; i < 4096; i++ {
				acc = acc*6364136223846793005 + 1442695040888963407
			}
			if ctx.Err() != nil {
				return
			}
		}
		if sleepDur > 0 {
			timer.Reset(sleepDur)
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
			}
		}
	}
}

// StartMemory allocates memory in 4 MiB chunks (touching every 4 KiB OS page)
// up to the requested memMB / memPct, strictly clamped to <= 85% of available
// cgroup/host memory. Returns the effective target size in bytes.
func (m *StressManager) StartMemory(memMB, memPct int) (int64, error) {
	if memMB < 0 || memPct < 0 || (memMB == 0 && memPct == 0) {
		return 0, fmt.Errorf("memory stress requires positive memory_mb or memory_pct (got memory_mb=%d, memory_pct=%d)", memMB, memPct)
	}

	m.memMu.Lock()
	defer m.memMu.Unlock()

	// Release any previous memory stress first so headroom reflects freed RAM.
	m.stopMemoryLocked()

	availBytes, err := m.availMemFn()
	if err != nil {
		return 0, fmt.Errorf("failed to determine available memory: %w", err)
	}
	if availBytes <= 0 {
		return 0, errors.New("no available memory headroom for memory stress")
	}

	targetBytes := computeMemoryTarget(availBytes, memMB, memPct)
	if targetBytes <= 0 {
		return 0, errors.New("effective memory stress target is 0 bytes")
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	ready := make(chan struct{})

	m.memCancel = cancel
	m.memDone = done
	m.memReady = ready
	m.memTargetBytes.Store(targetBytes)
	m.memAllocatedBytes.Store(0)

	go func() {
		defer close(done)
		freedBytes := allocateAndHoldMemory(ctx, targetBytes, ready, &m.memAllocatedBytes)
		m.memAllocatedBytes.Store(0)
		// Run GC + FreeOSMemory after allocateAndHoldMemory returns so its stack frame
		// (and chunk references) are completely out of scope and reclaimable.
		runtime.GC()
		debug.FreeOSMemory()
		if freedBytes > 0 {
			log.Printf("[HostStress] Freed %.1f MB of stress memory back to OS", float64(freedBytes)/(1024*1024))
		}
	}()

	return targetBytes, nil
}

// StopMemory cancels active memory stress, waits for references to be released
// and returned to the OS via runtime.GC() + debug.FreeOSMemory().
func (m *StressManager) StopMemory() {
	m.memMu.Lock()
	defer m.memMu.Unlock()
	m.stopMemoryLocked()
}

func (m *StressManager) stopMemoryLocked() {
	if m.memCancel != nil {
		m.memCancel()
		m.memCancel = nil
	}
	if m.memDone != nil {
		<-m.memDone
		m.memDone = nil
	}
	m.memReady = nil
	m.memTargetBytes.Store(0)
}

// StopAll halts all active CPU and memory stress workers and releases memory.
// Matches safety.CleanupHook for direct SafetyFuseManager registration.
func (m *StressManager) StopAll() error {
	m.StopCPU()
	m.StopMemory()
	return nil
}

// AllocatedMemoryBytes reports the number of bytes currently held by memory stress.
func (m *StressManager) AllocatedMemoryBytes() int64 {
	return m.memAllocatedBytes.Load()
}

// TargetMemoryBytes reports the active clamped memory stress target in bytes.
func (m *StressManager) TargetMemoryBytes() int64 {
	return m.memTargetBytes.Load()
}

func allocateAndHoldMemory(ctx context.Context, targetBytes int64, ready chan struct{}, counter *atomic.Int64) int64 {
	var chunks [][]byte
	var allocated int64

	for allocated < targetBytes {
		if ctx.Err() != nil {
			break
		}
		chunkSize := targetBytes - allocated
		if chunkSize > memChunkBytes {
			chunkSize = memChunkBytes
		}
		buf := make([]byte, chunkSize)
		for off := 0; off < len(buf); off += osPageSize {
			buf[off] = 1
		}
		chunks = append(chunks, buf)
		allocated += chunkSize
		counter.Store(allocated)
	}
	close(ready)

	<-ctx.Done()
	for i := range chunks {
		chunks[i] = nil
	}
	chunks = nil
	return allocated
}

func computeMemoryTarget(availBytes int64, memMB, memPct int) int64 {
	maxSafeBytes := scalePctInt64(availBytes, MaxMemoryCapPct)
	if maxSafeBytes <= 0 {
		return 0
	}

	var targetBytes int64
	hasTarget := false

	if memMB > 0 {
		const maxMB = math.MaxInt64 / (1024 * 1024)
		var mbBytes int64
		if int64(memMB) >= maxMB {
			mbBytes = maxSafeBytes
		} else {
			mbBytes = int64(memMB) * 1024 * 1024
		}
		targetBytes = mbBytes
		hasTarget = true
	}

	if memPct > 0 {
		clampedPct := memPct
		if clampedPct > MaxMemoryCapPct {
			clampedPct = MaxMemoryCapPct
		}
		pctBytes := scalePctInt64(availBytes, clampedPct)
		if !hasTarget || pctBytes < targetBytes {
			targetBytes = pctBytes
			hasTarget = true
		}
	}

	if targetBytes > maxSafeBytes {
		targetBytes = maxSafeBytes
	}
	return targetBytes
}

func scalePctInt64(value int64, pct int) int64 {
	return (value/100)*int64(pct) + ((value%100)*int64(pct))/100
}

func defaultAvailableMemory() (int64, error) {
	return readAvailableMemory(
		cgroupV2MaxPath,
		cgroupV2CurrentPath,
		cgroupV1LimitPath,
		cgroupV1UsagePath,
		procMeminfoPath,
	)
}

// readAvailableMemory resolves the effective memory headroom from Linux cgroup v2,
// cgroup v1, and /proc/meminfo, returning the strictest (smallest) finite ceiling.
func readAvailableMemory(cgV2Max, cgV2Cur, cgV1Limit, cgV1Usage, meminfoPath string) (int64, error) {
	hostAvail, hostTotal, hostErr := readProcMeminfo(meminfoPath)

	if cgAvail, ok := readCgroupV2Available(cgV2Max, cgV2Cur); ok {
		if hostErr == nil && hostAvail > 0 && hostAvail < cgAvail {
			return hostAvail, nil
		}
		return cgAvail, nil
	}

	if cgAvail, ok := readCgroupV1Available(cgV1Limit, cgV1Usage, hostTotal); ok {
		if hostErr == nil && hostAvail > 0 && hostAvail < cgAvail {
			return hostAvail, nil
		}
		return cgAvail, nil
	}

	if hostErr != nil {
		return 0, hostErr
	}
	return hostAvail, nil
}

func readCgroupV2Available(maxPath, curPath string) (int64, bool) {
	raw, err := os.ReadFile(maxPath)
	if err != nil {
		return 0, false
	}
	text := strings.TrimSpace(string(raw))
	if text == "" || text == "max" {
		return 0, false
	}
	limit, err := strconv.ParseInt(text, 10, 64)
	if err != nil || limit <= 0 {
		return 0, false
	}
	if cur, ok := readInt64File(curPath); ok && cur >= 0 {
		if cur >= limit {
			return 0, true
		}
		return limit - cur, true
	}
	return limit, true
}

func readCgroupV1Available(limitPath, usagePath string, hostTotal int64) (int64, bool) {
	limit, ok := readInt64File(limitPath)
	if !ok || limit <= 0 || limit >= cgroupV1UnlimitedThreshold {
		return 0, false
	}
	if hostTotal > 0 && limit >= hostTotal {
		return 0, false
	}
	if usage, ok := readInt64File(usagePath); ok && usage >= 0 {
		if usage >= limit {
			return 0, true
		}
		return limit - usage, true
	}
	return limit, true
}

func readInt64File(path string) (int64, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	v, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func readProcMeminfo(path string) (availBytes, totalBytes int64, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, 0, err
	}
	return parseProcMeminfo(data)
}

func parseProcMeminfo(data []byte) (availBytes, totalBytes int64, err error) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case strings.HasPrefix(line, "MemAvailable:"):
			if kb, ok := parseMeminfoKB(line); ok {
				availBytes = kb * 1024
			}
		case strings.HasPrefix(line, "MemTotal:"):
			if kb, ok := parseMeminfoKB(line); ok {
				totalBytes = kb * 1024
			}
		}
	}
	if availBytes <= 0 {
		availBytes = totalBytes
	}
	if availBytes <= 0 {
		return 0, 0, errors.New("meminfo missing MemAvailable and MemTotal")
	}
	return availBytes, totalBytes, nil
}

func parseMeminfoKB(line string) (int64, bool) {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return 0, false
	}
	v, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil || v <= 0 {
		return 0, false
	}
	return v, true
}
