package background

import (
	"sync"

	"security-core/internal/logger"
)

type TrayStatus struct {
	State string `json:"state"` // "protected", "warning", "critical"
	Logs  string `json:"logs"`
}

type BackgroundTrayDaemon struct {
	mu     sync.RWMutex
	log    *logger.Logger
	status TrayStatus
}

func NewBackgroundTrayDaemon(log *logger.Logger) *BackgroundTrayDaemon {
	return &BackgroundTrayDaemon{
		log: log.WithComponent("background-daemon"),
		status: TrayStatus{
			State: "protected",
			Logs:  "AegisCore service running silently as a background tray process.",
		},
	}
}

func (bd *BackgroundTrayDaemon) GetStatus() TrayStatus {
	bd.mu.RLock()
	defer bd.mu.RUnlock()
	return bd.status
}

func (bd *BackgroundTrayDaemon) SetState(state string) {
	bd.mu.Lock()
	defer bd.mu.Unlock()
	bd.status.State = state
	bd.log.Info("System tray operational state updated", map[string]interface{}{"state": state})
}
