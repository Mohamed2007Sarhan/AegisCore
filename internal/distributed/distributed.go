package distributed

import (
	"sync"

	"security-core/internal/logger"
)

type DistributedCore struct {
	mu           sync.Mutex
	log          *logger.Logger
	claimedKeys  map[string]string // EventID -> NodeID
	sharedEvents chan string
}

func NewDistributedCore(log *logger.Logger) *DistributedCore {
	return &DistributedCore{
		log:          log.WithComponent("distributed-cluster-sync"),
		claimedKeys:  make(map[string]string),
		sharedEvents: make(chan string, 1000),
	}
}

// ClaimEvent checks if another node has already processed this event. Returns true if claimed successfully.
func (d *DistributedCore) ClaimEvent(eventID string, nodeID string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()

	if owner, exists := d.claimedKeys[eventID]; exists {
		d.log.Info("Deduplication: Event has already been claimed by cluster node", map[string]interface{}{
			"event_id": eventID,
			"owner":    owner,
			"claimant": nodeID,
		})
		return false // Already claimed/processed
	}

	d.claimedKeys[eventID] = nodeID
	return true
}

func (d *DistributedCore) ClearClaims() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.claimedKeys = make(map[string]string)
}
