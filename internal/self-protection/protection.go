package self_protection

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/ioutil"
	"os"
	"sync"

	"security-core/internal/logger"
)

type Watchdog struct {
	mu       sync.Mutex
	log      *logger.Logger
	hashes   map[string]string // FilePath -> Hash
}

func NewWatchdog(log *logger.Logger) *Watchdog {
	return &Watchdog{
		log:    log.WithComponent("platform-self-protection-watchdog"),
		hashes: make(map[string]string),
	}
}

// ComputeHash calculates the SHA-256 signature of a target configuration or certificate file.
func (w *Watchdog) ComputeHash(filePath string) (string, error) {
	data, err := ioutil.ReadFile(filePath)
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:]), nil
}

// AddFileWatch registers a file path to track its baseline hash.
func (w *Watchdog) AddFileWatch(filePath string) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	hash, err := w.ComputeHash(filePath)
	if err != nil {
		return err
	}

	w.hashes[filePath] = hash
	w.log.Info("Registered critical file for self-protection integrity monitoring", map[string]interface{}{
		"file": filePath,
		"hash": hash[:8] + "...",
	})
	return nil
}

// VerifyIntegrity checks if any tracked files have been modified without authorization.
func (w *Watchdog) VerifyIntegrity() (bool, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	allFine := true
	for path, baseline := range w.hashes {
		current, err := w.ComputeHash(path)
		if err != nil {
			if os.IsNotExist(err) {
				w.log.Error("CRITICAL: Monitored platform file has been DELETED/REMOVED!", map[string]interface{}{
					"file": path,
				})
				allFine = false
				continue
			}
			return false, err
		}

		if current != baseline {
			w.log.Error(fmt.Sprintf("CRITICAL: Unauthorized modification detected in platform configuration file %s!", path), map[string]interface{}{
				"expected": baseline[:8] + "...",
				"actual":   current[:8] + "...",
			})
			allFine = false
		}
	}

	return allFine, nil
}
