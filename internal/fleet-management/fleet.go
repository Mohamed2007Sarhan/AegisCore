package fleet

import (
	"errors"
	"sync"
	"time"

	"security-core/internal/logger"
	"security-core/internal/models"
)

// WarningMessage must be clearly informed to the user.
const WarningMessage = "To protect multiple servers, the security agent must be installed on each server manually. The platform does not automatically spread or install itself."

type AgentNode struct {
	ID            string    `json:"id"`
	IP            string    `json:"ip"`
	Hostname      string    `json:"hostname"`
	Status        string    `json:"status"` // healthy, degraded, offline
	RiskScore     int       `json:"risk_score"`
	LastHeartbeat time.Time `json:"last_heartbeat"`
}

type FleetManager struct {
	mu           sync.RWMutex
	log          *logger.Logger
	isPrimary    bool
	agents       map[string]*AgentNode
	aggregatedEv []models.SecurityEvent
}

func NewFleetManager(log *logger.Logger, isPrimary bool) *FleetManager {
	// Print explicit security and authorization warning
	log.Warn("FLEET WARNING CONFIGURATION STATE ASSIGNED", map[string]interface{}{
		"info": WarningMessage,
	})

	return &FleetManager{
		log:          log.WithComponent("fleet-manager"),
		isPrimary:    isPrimary,
		agents:       make(map[string]*AgentNode),
		aggregatedEv: make([]models.SecurityEvent, 0),
	}
}

// IsPrimaryNode returns if the current running platform is the fleet coordinator.
func (f *FleetManager) IsPrimaryNode() bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.isPrimary
}

// RegisterAgent registers a manually-installed client server.
func (f *FleetManager) RegisterAgent(id string, ip string, hostname string, authorized bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	if !f.isPrimary {
		return errors.New("cannot register agents on non-Primary Security Nodes")
	}

	if !authorized {
		return errors.New("agent registration blocked: explicit manual authorization is required")
	}

	f.agents[id] = &AgentNode{
		ID:            id,
		IP:            ip,
		Hostname:      hostname,
		Status:        "healthy",
		RiskScore:     1,
		LastHeartbeat: time.Now(),
	}

	f.log.Info("Successfully registered manual server agent", map[string]interface{}{
		"agent_id":   id,
		"ip":         ip,
		"hostname":   hostname,
		"disclosure": WarningMessage,
	})

	return nil
}

// UpdateHeartbeat records client server availability.
func (f *FleetManager) UpdateHeartbeat(id string, risk int) bool {
	f.mu.Lock()
	defer f.mu.Unlock()

	if agent, exists := f.agents[id]; exists {
		agent.LastHeartbeat = time.Now()
		agent.RiskScore = risk
		if risk >= 8 {
			agent.Status = "degraded"
		} else {
			agent.Status = "healthy"
		}
		return true
	}
	return false
}

// AggregateEvent appends a security log from connected clients.
func (f *FleetManager) AggregateEvent(id string, event models.SecurityEvent) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.aggregatedEv = append(f.aggregatedEv, event)
	f.log.Info("Aggregated remote agent security event", map[string]interface{}{
		"agent_id":    id,
		"event_id":    event.ID,
		"description": event.Description,
	})
}

// GetAgents returns the current list of registered server agents.
func (f *FleetManager) GetAgents() []AgentNode {
	f.mu.RLock()
	defer f.mu.RUnlock()

	list := make([]AgentNode, 0, len(f.agents))
	for _, a := range f.agents {
		list = append(list, *a)
	}
	return list
}

// PruneOfflineAgents marks agents as offline if heartbeat has expired (e.g. >30s).
func (f *FleetManager) PruneOfflineAgents(timeout time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()

	now := time.Now()
	for _, a := range f.agents {
		if now.Sub(a.LastHeartbeat) > timeout {
			if a.Status != "offline" {
				a.Status = "offline"
				f.log.Warn("Server agent declared OFFLINE due to missed heartbeats", map[string]interface{}{
					"agent_id": a.ID,
					"hostname": a.Hostname,
				})
			}
		}
	}
}
