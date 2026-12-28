package host

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestValidateDiskWorkDir(t *testing.T) {
	validTemp := filepath.Join(t.TempDir(), "custom-fill")

	// Symlink escaping into /etc must be rejected even if the subpath doesn't exist yet.
	symlinkBase := t.TempDir()
	evilLink := filepath.Join(symlinkBase, "escape")
	if err := os.Symlink("/etc", evilLink); err != nil {
		t.Fatalf("create test symlink: %v", err)
	}

	tests := []struct {
		name    string
		dir     string
		want    string
		wantErr bool
	}{
		{name: "empty uses default", dir: "", want: DefaultDiskWorkDir},
		{name: "default path allowed", dir: DefaultDiskWorkDir, want: DefaultDiskWorkDir},
		{name: "custom tmp subdir allowed", dir: validTemp, want: validTemp},
		{name: "root rejected", dir: "/", wantErr: true},
		{name: "etc rejected", dir: "/etc", wantErr: true},
		{name: "etc subpath rejected", dir: "/etc/healtest", wantErr: true},
		{name: "usr rejected", dir: "/usr", wantErr: true},
		{name: "var lib rejected", dir: "/var/lib", wantErr: true},
		{name: "var lib subpath rejected", dir: "/var/lib/docker", wantErr: true},
		{name: "boot rejected", dir: "/boot", wantErr: true},
		{name: "home rejected", dir: "/home", wantErr: true},
		{name: "home user rejected", dir: "/home/pi/chaos", wantErr: true},
		{name: "bare tmp rejected", dir: "/tmp", wantErr: true},
		{name: "relative path rejected", dir: "tmp/chaos-fill", wantErr: true},
		{name: "symlink to etc rejected", dir: filepath.Join(evilLink, "sub"), wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ValidateDiskWorkDir(tc.dir)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ValidateDiskWorkDir(%q) expected error, got %q", tc.dir, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ValidateDiskWorkDir(%q) unexpected error: %v", tc.dir, err)
			}
			if got != tc.want {
				t.Fatalf("ValidateDiskWorkDir(%q) = %q, want %q", tc.dir, got, tc.want)
			}
		})
	}
}

func TestDiskManager_SafeFillAndDelete(t *testing.T) {
	const MiB = 1024 * 1024
	workDir := filepath.Join(t.TempDir(), "fill-work")

	dm, err := NewDiskManager(workDir)
	if err != nil {
		t.Fatalf("NewDiskManager failed: %v", err)
	}
	t.Cleanup(func() { _ = dm.CleanupAll() })

	// 8 MiB fill (2 x 4 MiB chunks) on live /tmp filesystem.
	targetBytes, err := dm.StartDiskFill(8)
	if err != nil {
		t.Fatalf("StartDiskFill(8) failed: %v", err)
	}
	if targetBytes != 8*MiB {
		t.Fatalf("expected targetBytes=%d, got %d", 8*MiB, targetBytes)
	}

	waitFillReady(t, dm, 3*time.Second)

	if got := dm.FillWrittenBytes(); got != 8*MiB {
		t.Fatalf("expected FillWrittenBytes=%d, got %d", 8*MiB, got)
	}

	// Verify actual non-sparse temp file(s) exist on disk totaling 8 MiB.
	var diskTotal int64
	entries, err := os.ReadDir(workDir)
	if err != nil {
		t.Fatalf("ReadDir(%q): %v", workDir, err)
	}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), fillFilePrefix) || !strings.HasSuffix(e.Name(), tempFileSuffix) {
			t.Fatalf("unexpected file in workDir: %s", e.Name())
		}
		info, infoErr := e.Info()
		if infoErr != nil {
			t.Fatalf("stat %s: %v", e.Name(), infoErr)
		}
		diskTotal += info.Size()
	}
	if diskTotal != 8*MiB {
		t.Fatalf("expected 8 MiB on disk, got %d bytes", diskTotal)
	}

	// StopDiskFill must delete 100% of allocated temp files.
	if err := dm.StopDiskFill(); err != nil {
		t.Fatalf("StopDiskFill failed: %v", err)
	}
	assertNoChaosTempFiles(t, workDir)
	if got := dm.FillWrittenBytes(); got != 0 {
		t.Fatalf("expected FillWrittenBytes=0 after StopDiskFill, got %d", got)
	}
}

func TestDiskManager_HeadroomGuardClampsAndRejects(t *testing.T) {
	const MiB = 1024 * 1024
	workDir := filepath.Join(t.TempDir(), "headroom-work")

	dm, err := NewDiskManager(workDir)
	if err != nil {
		t.Fatalf("NewDiskManager failed: %v", err)
	}
	t.Cleanup(func() { _ = dm.CleanupAll() })

	// 1. Small disk where 256 MiB floor > 10%: 1000 MiB total, 262 MiB available => max 6 MiB allowed.
	dm.statfsFn = func(string) (fsSpace, error) {
		return fsSpace{TotalBytes: 1000 * MiB, AvailBytes: 262 * MiB}, nil
	}

	targetBytes, err := dm.StartDiskFill(500)
	if err != nil {
		t.Fatalf("oversized fill should clamp cleanly, got error: %v", err)
	}
	if targetBytes != 6*MiB {
		t.Fatalf("expected clamped target 6 MiB (%d), got %d", 6*MiB, targetBytes)
	}
	waitFillReady(t, dm, 3*time.Second)
	if got := dm.FillWrittenBytes(); got != 6*MiB {
		t.Fatalf("expected 6 MiB written, got %d", got)
	}
	if err := dm.StopDiskFill(); err != nil {
		t.Fatalf("StopDiskFill failed: %v", err)
	}
	assertNoChaosTempFiles(t, workDir)

	// 2. Large disk where 10% floor > 256 MiB: 10,000 MiB total (10% = 1000 MiB), 1005 MiB avail => max 5 MiB.
	dm.statfsFn = func(string) (fsSpace, error) {
		return fsSpace{TotalBytes: 10000 * MiB, AvailBytes: 1005 * MiB}, nil
	}
	targetBytes, err = dm.StartDiskFill(math.MaxInt)
	if err != nil {
		t.Fatalf("MaxInt fill should clamp cleanly without overflow, got error: %v", err)
	}
	if targetBytes != 5*MiB {
		t.Fatalf("expected 10%% floor clamped target 5 MiB (%d), got %d", 5*MiB, targetBytes)
	}
	waitFillReady(t, dm, 3*time.Second)
	if err := dm.CleanupAll(); err != nil {
		t.Fatalf("CleanupAll failed: %v", err)
	}
	assertNoChaosTempFiles(t, workDir)

	// 3. Free space already at or below floor must reject cleanly without creating files.
	dm.statfsFn = func(string) (fsSpace, error) {
		return fsSpace{TotalBytes: 1000 * MiB, AvailBytes: 200 * MiB}, nil
	}
	if _, err := dm.StartDiskFill(16); err == nil {
		t.Fatal("expected error when available disk space is below 256 MiB floor")
	}
	assertNoChaosTempFiles(t, workDir)

	// 4. Non-positive fillMB must be rejected cleanly.
	if _, err := dm.StartDiskFill(0); err == nil {
		t.Fatal("expected error for fillMB=0")
	}
	if _, err := dm.StartDiskFill(-10); err == nil {
		t.Fatal("expected error for fillMB=-10")
	}
}

func TestDiskManager_DiskIOStartSyncAndStop(t *testing.T) {
	workDir := filepath.Join(t.TempDir(), "io-work")

	dm, err := NewDiskManager(workDir)
	if err != nil {
		t.Fatalf("NewDiskManager failed: %v", err)
	}
	t.Cleanup(func() { _ = dm.CleanupAll() })

	// Verify clamping of oversized workers and out-of-range blockKB.
	w, blk, err := dm.StartDiskIO(99, 2)
	if err != nil {
		t.Fatalf("StartDiskIO failed: %v", err)
	}
	if w != MaxDiskIOWorkers || blk != MinDiskIOBlockKB {
		t.Fatalf("StartDiskIO(99, 2) = (%d, %d), want (%d, %d)", w, blk, MaxDiskIOWorkers, MinDiskIOBlockKB)
	}

	// Wait until Sync() has executed at least once.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if dm.IOSyncOps() > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if ops := dm.IOSyncOps(); ops == 0 {
		t.Fatal("expected Disk I/O workers to execute at least one file.Sync()")
	}

	if err := dm.StopDiskIO(); err != nil {
		t.Fatalf("StopDiskIO failed: %v", err)
	}
	assertNoChaosTempFiles(t, workDir)

	// Also verify default blockKB=64 and high blockKB clamping to 1024.
	w, blk, err = dm.StartDiskIO(0, 0)
	if err != nil {
		t.Fatalf("StartDiskIO(0, 0) failed: %v", err)
	}
	if w != DefaultDiskIOWorkers || blk != DefaultDiskIOBlockKB {
		t.Fatalf("StartDiskIO(0, 0) = (%d, %d), want (%d, %d)", w, blk, DefaultDiskIOWorkers, DefaultDiskIOBlockKB)
	}
	w, blk, err = dm.StartDiskIO(2, 4096)
	if err != nil {
		t.Fatalf("StartDiskIO(2, 4096) failed: %v", err)
	}
	if w != 2 || blk != MaxDiskIOBlockKB {
		t.Fatalf("StartDiskIO(2, 4096) = (%d, %d), want (2, %d)", w, blk, MaxDiskIOBlockKB)
	}
	if err := dm.CleanupAll(); err != nil {
		t.Fatalf("CleanupAll failed: %v", err)
	}
	assertNoChaosTempFiles(t, workDir)
}

func TestDiskManager_StartupOrphanSweep(t *testing.T) {
	workDir := filepath.Join(t.TempDir(), "orphan-work")
	if err := os.MkdirAll(workDir, 0o750); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	orphans := []string{
		"healtest-fill-stale.tmp",
		"healtest-fill-99-0.tmp",
		"healtest-io-42-1.tmp",
	}
	for _, name := range orphans {
		if err := os.WriteFile(filepath.Join(workDir, name), []byte("stale-data"), 0o600); err != nil {
			t.Fatalf("write orphan %s: %v", name, err)
		}
	}
	// Non-healtest files inside the directory must remain untouched.
	unrelated := filepath.Join(workDir, "keep-me.txt")
	if err := os.WriteFile(unrelated, []byte("keep"), 0o600); err != nil {
		t.Fatalf("write unrelated file: %v", err)
	}

	dm, err := NewDiskManager(workDir)
	if err != nil {
		t.Fatalf("NewDiskManager: %v", err)
	}
	if err := dm.CleanupAll(); err != nil {
		t.Fatalf("CleanupAll orphan sweep failed: %v", err)
	}

	assertNoChaosTempFiles(t, workDir)
	if _, err := os.Stat(unrelated); err != nil {
		t.Fatalf("expected unrelated file %s to remain untouched: %v", unrelated, err)
	}
}

func TestDiskManager_ConcurrentRace(t *testing.T) {
	workDir := filepath.Join(t.TempDir(), "race-work")
	dm, err := NewDiskManager(workDir)
	if err != nil {
		t.Fatalf("NewDiskManager: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 4; j++ {
				if id%2 == 0 {
					_, _ = dm.StartDiskFill(4)
					time.Sleep(5 * time.Millisecond)
					_ = dm.StopDiskFill()
				} else {
					_, _, _ = dm.StartDiskIO(1, 64)
					time.Sleep(5 * time.Millisecond)
					_ = dm.StopDiskIO()
				}
				if j == 2 {
					_ = dm.CleanupAll()
				}
			}
		}(i)
	}
	wg.Wait()

	if err := dm.CleanupAll(); err != nil {
		t.Fatalf("final CleanupAll failed: %v", err)
	}
	assertNoChaosTempFiles(t, workDir)
}

func waitFillReady(t *testing.T, dm *DiskManager, timeout time.Duration) {
	t.Helper()
	dm.fillMu.Lock()
	ready := dm.fillReady
	dm.fillMu.Unlock()
	if ready == nil {
		t.Fatal("expected active fillReady channel")
	}
	select {
	case <-ready:
	case <-time.After(timeout):
		t.Fatalf("timed out after %v waiting for disk fill to finish writing", timeout)
	}
}

func assertNoChaosTempFiles(t *testing.T, workDir string) {
	t.Helper()
	entries, err := os.ReadDir(workDir)
	if err != nil {
		if os.IsNotExist(err) {
			return
		}
		t.Fatalf("ReadDir(%q): %v", workDir, err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), tempFilePrefix) && strings.HasSuffix(e.Name(), tempFileSuffix) {
			t.Fatalf("found leftover chaos temp file: %s", e.Name())
		}
	}
}
