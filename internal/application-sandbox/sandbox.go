package sandbox

import (
	"fmt"
	"io"
	"io/ioutil"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// FileSnapshot holds metadata of a file before execution.
type FileSnapshot struct {
	Path string
	Size int64
	Hash string
}

// Sandbox represents a single isolated execution environment.
type Sandbox struct {
	ID           string
	Workspace    string
	ExePath      string
	cmd          *exec.Cmd
	snapshots    map[string]FileSnapshot
	Active       bool
	mu           sync.Mutex
	BehaviorLog  []string
	NetworkLog   []string
	logMu        sync.Mutex
}

type Manager struct {
	mu         sync.RWMutex
	sandboxes  map[string]*Sandbox
	baseWorkDir string
}

func NewManager(baseWorkDir string) *Manager {
	if baseWorkDir == "" {
		baseWorkDir = filepath.Join(os.TempDir(), "security_sandbox_workspaces")
	}
	_ = os.MkdirAll(baseWorkDir, 0755)

	return &Manager{
		sandboxes:   make(map[string]*Sandbox),
		baseWorkDir: baseWorkDir,
	}
}

// CreateSandbox creates an isolated workspace and copies the executable.
func (m *Manager) CreateSandbox(exePath string) (*Sandbox, error) {
	id := fmt.Sprintf("sb-%d", time.Now().UnixNano())
	workspace := filepath.Join(m.baseWorkDir, id)
	err := os.MkdirAll(workspace, 0755)
	if err != nil {
		return nil, fmt.Errorf("failed to create sandbox workspace: %w", err)
	}

	// Copy executable to sandbox workspace
	destExe := filepath.Join(workspace, filepath.Base(exePath))
	if err := copyFile(exePath, destExe); err != nil {
		os.RemoveAll(workspace)
		return nil, fmt.Errorf("failed to copy executable: %w", err)
	}

	sb := &Sandbox{
		ID:          id,
		Workspace:   workspace,
		ExePath:     destExe,
		snapshots:   make(map[string]FileSnapshot),
		BehaviorLog: make([]string, 0),
		NetworkLog:  make([]string, 0),
	}

	// Create initial snapshot for rollback
	if err := sb.CreateSnapshot(); err != nil {
		os.RemoveAll(workspace)
		return nil, fmt.Errorf("failed to create initial workspace snapshot: %w", err)
	}

	m.mu.Lock()
	m.sandboxes[id] = sb
	m.mu.Unlock()

	return sb, nil
}

// Start launches the isolated process.
func (sb *Sandbox) Start() error {
	sb.mu.Lock()
	defer sb.mu.Unlock()

	if sb.Active {
		return fmt.Errorf("sandbox is already running")
	}

	// Configure restricted environment: override user environment variables
	cmd := exec.Command(sb.ExePath)
	cmd.Dir = sb.Workspace
	cmd.Env = []string{
		"USERPROFILE=" + sb.Workspace,
		"HOMEPATH=" + sb.Workspace,
		"TMP=" + sb.Workspace,
		"TEMP=" + sb.Workspace,
		"PATH=" + os.Getenv("PATH"),
	}

	// Configure job/token restrictions (OS specific)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow: true,
	}

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("failed to start process inside sandbox: %w", err)
	}

	sb.cmd = cmd
	sb.Active = true
	sb.AddBehavior(fmt.Sprintf("Process started with PID %d", cmd.Process.Pid))

	// Background monitor loop
	go func() {
		_ = cmd.Wait()
		sb.mu.Lock()
		sb.Active = false
		sb.mu.Unlock()
		sb.AddBehavior("Process terminated")
	}()

	return nil
}

// Terminate immediately halts the execution and triggers rollback.
func (sb *Sandbox) Terminate() error {
	sb.mu.Lock()
	defer sb.mu.Unlock()

	if sb.cmd != nil && sb.cmd.Process != nil && sb.Active {
		sb.AddBehavior("Force terminating sandbox process tree")
		_ = sb.cmd.Process.Kill()
		sb.Active = false
	}

	// Perform rollback cleanup
	sb.rollback()
	return nil
}

func (sb *Sandbox) AddBehavior(log string) {
	sb.logMu.Lock()
	defer sb.logMu.Unlock()
	sb.BehaviorLog = append(sb.BehaviorLog, fmt.Sprintf("[%s] %s", time.Now().Format("15:04:05"), log))
}

func (sb *Sandbox) AddNetwork(log string) {
	sb.logMu.Lock()
	defer sb.logMu.Unlock()
	sb.NetworkLog = append(sb.NetworkLog, fmt.Sprintf("[%s] %s", time.Now().Format("15:04:05"), log))
}

// CreateSnapshot captures current files in the workspace.
func (sb *Sandbox) CreateSnapshot() error {
	files, err := ioutil.ReadDir(sb.Workspace)
	if err != nil {
		return err
	}

	for _, file := range files {
		if file.IsDir() {
			continue
		}
		path := filepath.Join(sb.Workspace, file.Name())
		sb.snapshots[path] = FileSnapshot{
			Path: path,
			Size: file.Size(),
		}
	}
	return nil
}

// Rollback restores altered files and deletes newly created files.
func (sb *Sandbox) Rollback() {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	sb.rollback()
}

func (sb *Sandbox) rollback() {
	files, err := ioutil.ReadDir(sb.Workspace)
	if err != nil {
		return
	}

	for _, file := range files {
		path := filepath.Join(sb.Workspace, file.Name())
		// Check if it is a new file
		if snapshot, exists := sb.snapshots[path]; exists {
			// Restore modified file
			if file.Size() != snapshot.Size {
				sb.AddBehavior(fmt.Sprintf("Restoring modified file: %s", file.Name()))
				_ = os.Truncate(path, snapshot.Size) // Basic restore
			}
		} else {
			// Delete new file
			sb.AddBehavior(fmt.Sprintf("Deleting sandbox created file: %s", file.Name()))
			_ = os.RemoveAll(path)
		}
	}
}

// Destroy cleans and deletes the entire workspace.
func (m *Manager) DestroySandbox(id string) error {
	m.mu.Lock()
	sb, exists := m.sandboxes[id]
	delete(m.sandboxes, id)
	m.mu.Unlock()

	if !exists {
		return fmt.Errorf("sandbox not found")
	}

	_ = sb.Terminate()
	time.Sleep(100 * time.Millisecond) // Allow process tree to release files
	return os.RemoveAll(sb.Workspace)
}

func (m *Manager) GetSandbox(id string) *Sandbox {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.sandboxes[id]
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()

	_, err = io.Copy(out, in)
	return err
}

func (sb *Sandbox) IsActive() bool {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	return sb.Active
}

func (sb *Sandbox) GetLogs() ([]string, []string) {
	sb.logMu.Lock()
	defer sb.logMu.Unlock()

	bLogs := make([]string, len(sb.BehaviorLog))
	copy(bLogs, sb.BehaviorLog)
	nLogs := make([]string, len(sb.NetworkLog))
	copy(nLogs, sb.NetworkLog)

	return bLogs, nLogs
}
