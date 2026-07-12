package high_availability

import (
	"sync"
	"time"

	"security-core/internal/logger"
)

type HAController struct {
	mu            sync.Mutex
	log           *logger.Logger
	nodeID        string
	role          string    // primary, secondary
	peerHeartbeat time.Time
	peerStatus    string    // active, failed
}

func NewHAController(log *logger.Logger, nodeID string, role string) *HAController {
	return &HAController{
		log:           log.WithComponent("ha-controller"),
		nodeID:        nodeID,
		role:          role,
		peerHeartbeat: time.Now(),
		peerStatus:    "active",
	}
}

// ReceivePeerHeartbeat registers a health check pulse from the alternate node.
func (h *HAController) ReceivePeerHeartbeat() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.peerHeartbeat = time.Now()
	h.peerStatus = "active"
}

// CheckFailover verifies if the active leader has timed out, triggering failover.
func (h *HAController) CheckFailover() bool {
	h.mu.Lock()
	defer h.mu.Unlock()

	// Only secondary nodes can failover to take control
	if h.role != "secondary" {
		return false
	}

	if time.Since(h.peerHeartbeat) > 2*time.Second {
		h.role = "primary"
		h.peerStatus = "failed"
		h.log.Warn("Primary node heartbeat timed out. Promoting secondary node to PRIMARY leader status.", map[string]interface{}{
			"promoted_node": h.nodeID,
			"last_seen":     h.peerHeartbeat,
		})
		return true
	}

	return false
}

func (h *HAController) GetStatus() (string, string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.role, h.peerStatus
}
