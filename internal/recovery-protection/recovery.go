package recovery_protection

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"security-core/internal/logger"
)

type RecoveryProfile struct {
	AccountName string `json:"account_name"`
	RootDir     string `json:"root_dir"`
	Enabled     bool   `json:"enabled"`
}

type RecoveryManager struct {
	mu       sync.Mutex
	log      *logger.Logger
	profiles map[string]*RecoveryProfile
}

func NewRecoveryManager(log *logger.Logger) *RecoveryManager {
	return &RecoveryManager{
		log:      log.WithComponent("recovery-protection-manager"),
		profiles: make(map[string]*RecoveryProfile),
	}
}

// EnableRecoveryProfile instantiates a separate recovery workspace for a server agent.
func (r *RecoveryManager) EnableRecoveryProfile(accountName string, workspaceBase string) (*RecoveryProfile, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if accountName == "" {
		return nil, errors.New("recovery account name is required")
	}

	if workspaceBase == "" {
		workspaceBase = filepath.Join(os.TempDir(), "recovery_environments")
	}

	rootDir := filepath.Join(workspaceBase, accountName)
	err := os.MkdirAll(rootDir, 0700) // Restrict directory permissions: Read/Write by owner only
	if err != nil {
		return nil, fmt.Errorf("failed to allocate isolated recovery workspace directory: %w", err)
	}

	profile := &RecoveryProfile{
		AccountName: accountName,
		RootDir:     rootDir,
		Enabled:     true,
	}

	r.profiles[accountName] = profile

	r.log.Warn("Emergency recovery profile initialized and enabled", map[string]interface{}{
		"account":    accountName,
		"root_dir":   rootDir,
		"disclaimer": "This profile runs with isolated permissions and is reserved exclusively for emergency analysis and rollback.",
	})

	return profile, nil
}

// DisableRecoveryProfile disables active profiles.
func (r *RecoveryManager) DisableRecoveryProfile(accountName string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if p, exists := r.profiles[accountName]; exists {
		p.Enabled = false
		r.log.Info("Emergency recovery profile disabled", map[string]interface{}{
			"account": accountName,
		})
	}
}

func (r *RecoveryManager) GetProfile(accountName string) *RecoveryProfile {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.profiles[accountName]
}
