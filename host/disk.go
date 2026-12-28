package host

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
)

const (
	// DefaultDiskWorkDir is the default managed scratch directory for disk chaos.
	DefaultDiskWorkDir = "/tmp/healtest-chaos-fill"

	// Mandatory free-space headroom floor: at least 10% of total filesystem
	// space OR 256 MiB, whichever is larger, must always remain free.
	MinFreeDiskPct   = 10
	MinFreeDiskBytes = 256 * 1024 * 1024

	diskFillChunkBytes   = 4 * 1024 * 1024  // 4 MiB write buffers
	diskFillMaxFileBytes = 64 * 1024 * 1024 // 64 MiB max per temp file

	// Disk I/O pressure defaults and bounds.
	DefaultDiskIOWorkers = 1
	MinDiskIOWorkers     = 1
	MaxDiskIOWorkers     = 4
	DefaultDiskIOBlockKB = 64
	MinDiskIOBlockKB     = 4
	MaxDiskIOBlockKB     = 1024
	diskIORollingBytes   = 16 * 1024 * 1024 // 16 MiB rolling file per worker

	tempFilePrefix = "healtest-"
	fillFilePrefix = "healtest-fill-"
	ioFilePrefix   = "healtest-io-"
	tempFileSuffix = ".tmp"
)

var (
	forbiddenExactDirs = []string{"/", "/tmp", "/var"}
	forbiddenSubtrees  = []string{
		"/etc",
		"/usr",
		"/var/lib",
		"/boot",
		"/home",
		"/proc",
		"/sys",
		"/dev",
		"/bin",
		"/sbin",
		"/lib",
		"/lib64",
		"/root",
		"/run",
	}
)

type fsSpace struct {
	TotalBytes uint64
	AvailBytes uint64
}

// DiskManager coordinates safe temporary disk fill (guarded by Statfs headroom
// checks) and bounded rolling-file disk I/O pressure inside an isolated workDir.
type DiskManager struct {
	workDir  string
	statfsFn func(string) (fsSpace, error)

	ioMu      sync.Mutex
	ioCancel  context.CancelFunc
	ioWG      *sync.WaitGroup
	ioSyncOps atomic.Int64

	fillMu           sync.Mutex
	fillCancel       context.CancelFunc
	fillDone         chan struct{}
	fillReady        chan struct{}
	fillTargetBytes  atomic.Int64
	fillWrittenBytes atomic.Int64

	nextRunID atomic.Uint64
}

// NewDiskManager creates a DiskManager scoped to workDir (defaulting to
// DefaultDiskWorkDir when empty) after validating that workDir is not a
// protected system path or symlink into one.
func NewDiskManager(workDir string) (*DiskManager, error) {
	validated, err := ValidateDiskWorkDir(workDir)
	if err != nil {
		return nil, err
	}
	return &DiskManager{
		workDir:  validated,
		statfsFn: defaultStatFS,
	}, nil
}

// WorkDir returns the validated managed directory used for chaos scratch files.
func (m *DiskManager) WorkDir() string {
	return m.workDir
}

// ValidateDiskWorkDir validates and normalizes a chaos disk directory, refusing
// relative paths, protected system paths, and symlinks pointing into them.
func ValidateDiskWorkDir(dir string) (string, error) {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return DefaultDiskWorkDir, nil
	}
	if !filepath.IsAbs(trimmed) {
		return "", fmt.Errorf("CHAOS_DISK_DIR %q must be an absolute path", dir)
	}
	clean := filepath.Clean(trimmed)
	if err := checkForbiddenPath(clean); err != nil {
		return "", err
	}

	resolved, err := resolveWithAncestorSymlinks(clean)
	if err != nil {
		return "", fmt.Errorf("resolve CHAOS_DISK_DIR %q: %w", dir, err)
	}
	if err := checkForbiddenPath(resolved); err != nil {
		return "", fmt.Errorf("CHAOS_DISK_DIR %q resolves to forbidden path %q: %w", dir, resolved, err)
	}

	if info, statErr := os.Stat(clean); statErr == nil && !info.IsDir() {
		return "", fmt.Errorf("CHAOS_DISK_DIR %q exists and is not a directory", clean)
	}

	return clean, nil
}

func checkForbiddenPath(p string) error {
	for _, exact := range forbiddenExactDirs {
		if p == exact {
			return fmt.Errorf("forbidden disk chaos directory %q", p)
		}
	}
	for _, prefix := range forbiddenSubtrees {
		if p == prefix || strings.HasPrefix(p, prefix+"/") {
			return fmt.Errorf("forbidden system directory %q (matches %s)", p, prefix)
		}
	}
	return nil
}

func resolveWithAncestorSymlinks(clean string) (string, error) {
	cur := clean
	var tail []string
	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return filepath.Clean(resolved), nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return clean, nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func (m *DiskManager) ensureWorkDir() error {
	if err := os.MkdirAll(m.workDir, 0o750); err != nil {
		return fmt.Errorf("create disk chaos work dir %q: %w", m.workDir, err)
	}
	return nil
}

// StartDiskFill allocates non-sparse temporary files (healtest-fill-*.tmp)
// inside workDir up to fillMB MiB, strictly clamped so at least 10% of the
// filesystem or 256 MiB (whichever is larger) always remains free.
// Returns the effective clamped fill target in bytes.
func (m *DiskManager) StartDiskFill(fillMB int) (int64, error) {
	if fillMB <= 0 {
		return 0, fmt.Errorf("fill_disk requires positive disk_fill_mb (got %d)", fillMB)
	}

	m.fillMu.Lock()
	defer m.fillMu.Unlock()

	// Reclaim any prior fill before checking available headroom via Statfs.
	if err := m.stopDiskFillLocked(); err != nil {
		return 0, err
	}

	if err := m.ensureWorkDir(); err != nil {
		return 0, err
	}

	space, err := m.statfsFn(m.workDir)
	if err != nil {
		return 0, fmt.Errorf("statfs %q: %w", m.workDir, err)
	}

	targetBytes, floorBytes, clamped, err := computeDiskFillTarget(space, fillMB)
	if err != nil {
		return 0, err
	}
	if clamped {
		log.Printf("[HostDisk] Clamped fill_disk from %d MB to %d MB to preserve mandatory %d MB free-space floor",
			fillMB, targetBytes/(1024*1024), floorBytes/(1024*1024))
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	ready := make(chan struct{})
	runID := m.nextRunID.Add(1)

	m.fillCancel = cancel
	m.fillDone = done
	m.fillReady = ready
	m.fillTargetBytes.Store(int64(targetBytes))
	m.fillWrittenBytes.Store(0)

	go func() {
		defer close(done)
		created := m.writeFillFiles(ctx, runID, targetBytes, floorBytes)
		close(ready)

		<-ctx.Done()

		for _, path := range created {
			_ = os.Remove(path)
		}
		m.fillWrittenBytes.Store(0)
	}()

	return int64(targetBytes), nil
}

// StopDiskFill cancels any active disk fill, waits for partial/completed files
// to be removed, and sweeps any remaining healtest-fill-*.tmp files.
func (m *DiskManager) StopDiskFill() error {
	m.fillMu.Lock()
	defer m.fillMu.Unlock()
	return m.stopDiskFillLocked()
}

func (m *DiskManager) stopDiskFillLocked() error {
	if m.fillCancel != nil {
		m.fillCancel()
		m.fillCancel = nil
	}
	if m.fillDone != nil {
		<-m.fillDone
		m.fillDone = nil
	}
	m.fillReady = nil
	m.fillTargetBytes.Store(0)
	m.fillWrittenBytes.Store(0)
	return m.sweepTempFiles(fillFilePrefix)
}

func (m *DiskManager) writeFillFiles(ctx context.Context, runID, targetBytes, floorBytes uint64) []string {
	chunkBuf := makePatternBuffer(diskFillChunkBytes)
	var created []string
	var totalWritten uint64
	fileIdx := 0

	for totalWritten < targetBytes && ctx.Err() == nil {
		path := filepath.Join(m.workDir, fmt.Sprintf("%s%d-%d%s", fillFilePrefix, runID, fileIdx, tempFileSuffix))
		fileIdx++

		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			log.Printf("[HostDisk] failed to create fill temp file %s: %v", path, err)
			return created
		}
		created = append(created, path)

		var fileWritten uint64
		for fileWritten < diskFillMaxFileBytes && totalWritten < targetBytes {
			if ctx.Err() != nil {
				_ = f.Close()
				return created
			}

			remaining := targetBytes - totalWritten
			toWrite := uint64(diskFillChunkBytes)
			if remaining < toWrite {
				toWrite = remaining
			}
			if fileRem := diskFillMaxFileBytes - fileWritten; fileRem < toWrite {
				toWrite = fileRem
			}

			// Live Statfs re-check before each chunk guarantees external disk activity
			// cannot push the filesystem past the mandatory free-space floor.
			if liveSpace, statErr := m.statfsFn(m.workDir); statErr == nil {
				if liveSpace.AvailBytes <= floorBytes {
					_ = f.Close()
					return created
				}
				if liveHeadroom := liveSpace.AvailBytes - floorBytes; toWrite > liveHeadroom {
					toWrite = liveHeadroom
				}
			}
			if toWrite == 0 {
				_ = f.Close()
				return created
			}

			n, writeErr := f.Write(chunkBuf[:toWrite])
			if n > 0 {
				fileWritten += uint64(n)
				totalWritten += uint64(n)
				m.fillWrittenBytes.Store(int64(totalWritten))
			}
			if writeErr != nil {
				log.Printf("[HostDisk] stopping fill_disk early on write error: %v", writeErr)
				_ = f.Close()
				return created
			}
		}

		_ = f.Close()
	}

	return created
}

// StartDiskIO launches bounded sequential write + Sync() + read loops on fixed
// 16 MiB rolling scratch files inside workDir. workers is clamped to 1..4 and
// blockKB to 4..1024 (default 64 KB).
func (m *DiskManager) StartDiskIO(workers, blockKB int) (int, int, error) {
	if workers <= 0 {
		workers = DefaultDiskIOWorkers
	}
	if workers < MinDiskIOWorkers {
		workers = MinDiskIOWorkers
	} else if workers > MaxDiskIOWorkers {
		workers = MaxDiskIOWorkers
	}

	if blockKB <= 0 {
		blockKB = DefaultDiskIOBlockKB
	}
	if blockKB < MinDiskIOBlockKB {
		blockKB = MinDiskIOBlockKB
	} else if blockKB > MaxDiskIOBlockKB {
		blockKB = MaxDiskIOBlockKB
	}

	m.ioMu.Lock()
	defer m.ioMu.Unlock()

	if err := m.stopDiskIOLocked(); err != nil {
		return 0, 0, err
	}

	if err := m.ensureWorkDir(); err != nil {
		return 0, 0, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	runID := m.nextRunID.Add(1)

	m.ioCancel = cancel
	m.ioWG = &wg
	m.ioSyncOps.Store(0)

	blockBytes := blockKB * 1024
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		workerIdx := w
		go func() {
			defer wg.Done()
			m.runDiskIOWorker(ctx, runID, workerIdx, blockBytes)
		}()
	}

	return workers, blockKB, nil
}

// StopDiskIO cancels active disk I/O workers, waits for clean exit, and removes
// all healtest-io-*.tmp scratch files.
func (m *DiskManager) StopDiskIO() error {
	m.ioMu.Lock()
	defer m.ioMu.Unlock()
	return m.stopDiskIOLocked()
}

func (m *DiskManager) stopDiskIOLocked() error {
	if m.ioCancel != nil {
		m.ioCancel()
		m.ioCancel = nil
	}
	if m.ioWG != nil {
		m.ioWG.Wait()
		m.ioWG = nil
	}
	return m.sweepTempFiles(ioFilePrefix)
}

func (m *DiskManager) runDiskIOWorker(ctx context.Context, runID uint64, workerIdx, blockSize int) {
	path := filepath.Join(m.workDir, fmt.Sprintf("%s%d-%d%s", ioFilePrefix, runID, workerIdx, tempFileSuffix))
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		log.Printf("[HostDisk] disk I/O worker %d failed to open %s: %v", workerIdx, path, err)
		return
	}
	defer func() {
		_ = f.Close()
		_ = os.Remove(path)
	}()

	writeBuf := makePatternBuffer(blockSize)
	readBuf := make([]byte, blockSize)
	blocksPerPass := diskIORollingBytes / blockSize
	if blocksPerPass < 1 {
		blocksPerPass = 1
	}

	for ctx.Err() == nil {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return
		}
		writtenBlocks := 0
		for i := 0; i < blocksPerPass; i++ {
			if ctx.Err() != nil {
				return
			}
			if _, err := f.Write(writeBuf); err != nil {
				return
			}
			if err := f.Sync(); err != nil {
				return
			}
			m.ioSyncOps.Add(1)
			writtenBlocks++
		}

		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return
		}
		for i := 0; i < writtenBlocks; i++ {
			if ctx.Err() != nil {
				return
			}
			if _, err := io.ReadFull(f, readBuf); err != nil {
				break
			}
		}
	}
}

// CleanupAll stops active disk I/O and fill workers and deletes every
// healtest-*.tmp file inside workDir, including crash orphans.
// Matches safety.CleanupHook for direct SafetyFuseManager registration.
func (m *DiskManager) CleanupAll() error {
	var errs []string
	if err := m.StopDiskIO(); err != nil {
		errs = append(errs, err.Error())
	}
	if err := m.StopDiskFill(); err != nil {
		errs = append(errs, err.Error())
	}

	// Lock order ioMu -> fillMu prevents races with concurrent Start* calls.
	m.ioMu.Lock()
	m.fillMu.Lock()
	sweepErr := m.sweepTempFiles(tempFilePrefix)
	m.fillMu.Unlock()
	m.ioMu.Unlock()

	if sweepErr != nil {
		errs = append(errs, sweepErr.Error())
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// FillWrittenBytes reports the bytes currently written by an active disk fill.
func (m *DiskManager) FillWrittenBytes() int64 {
	return m.fillWrittenBytes.Load()
}

// FillTargetBytes reports the effective clamped target of an active disk fill.
func (m *DiskManager) FillTargetBytes() int64 {
	return m.fillTargetBytes.Load()
}

// IOSyncOps reports the number of file.Sync() operations completed in the current Disk I/O run.
func (m *DiskManager) IOSyncOps() int64 {
	return m.ioSyncOps.Load()
}

func (m *DiskManager) sweepTempFiles(prefix string) error {
	entries, err := os.ReadDir(m.workDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read disk chaos dir %q: %w", m.workDir, err)
	}

	var errs []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, tempFileSuffix) {
			continue
		}
		fullPath := filepath.Join(m.workDir, name)
		if remErr := os.Remove(fullPath); remErr != nil && !errors.Is(remErr, os.ErrNotExist) {
			errs = append(errs, fmt.Sprintf("%s: %v", name, remErr))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("failed to remove chaos temp files: %s", strings.Join(errs, "; "))
	}
	return nil
}

func defaultStatFS(path string) (fsSpace, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return fsSpace{}, err
	}
	if st.Bsize <= 0 {
		return fsSpace{}, fmt.Errorf("invalid filesystem block size: %d", st.Bsize)
	}
	bsize := uint64(st.Bsize)
	return fsSpace{
		TotalBytes: st.Blocks * bsize,
		AvailBytes: st.Bavail * bsize,
	}, nil
}

func computeDiskFillTarget(space fsSpace, fillMB int) (targetBytes, floorBytes uint64, clamped bool, err error) {
	if fillMB <= 0 {
		return 0, 0, false, fmt.Errorf("fill_disk requires positive disk_fill_mb (got %d)", fillMB)
	}

	// Ceiling percentage without uint64 overflow: ceil(TotalBytes * MinFreeDiskPct / 100).
	tenPct := (space.TotalBytes/100)*MinFreeDiskPct + ((space.TotalBytes%100)*MinFreeDiskPct+99)/100
	floorBytes = MinFreeDiskBytes
	if tenPct > floorBytes {
		floorBytes = tenPct
	}

	if space.AvailBytes <= floorBytes {
		return 0, floorBytes, false, fmt.Errorf(
			"insufficient free disk headroom: available %d MB <= mandatory safety floor %d MB",
			space.AvailBytes/(1024*1024), floorBytes/(1024*1024),
		)
	}

	maxAllowed := space.AvailBytes - floorBytes
	if maxAllowed > math.MaxInt64 {
		maxAllowed = math.MaxInt64
	}
	const maxFillMB = math.MaxUint64 / (1024 * 1024)
	if uint64(fillMB) >= maxFillMB {
		return maxAllowed, floorBytes, true, nil
	}

	requested := uint64(fillMB) * 1024 * 1024
	if requested > maxAllowed {
		return maxAllowed, floorBytes, true, nil
	}
	return requested, floorBytes, false, nil
}

func makePatternBuffer(size int) []byte {
	buf := make([]byte, size)
	var x uint64 = 0x9e3779b97f4a7c15
	i := 0
	for ; i+8 <= size; i += 8 {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		binary.LittleEndian.PutUint64(buf[i:i+8], x)
	}
	for ; i < size; i++ {
		buf[i] = 0xA5
	}
	return buf
}
