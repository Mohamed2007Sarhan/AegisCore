package decision

import (
	"sync"
	"time"
)

// Decision represents a recommended threat remediation action.
type Decision struct {
	ID               string    `json:"id"`
	Action           string    `json:"action"`            // block_ip, isolate_host, disable_account, create_firewall_rule, collect_evidence
	Risk             int       `json:"risk"`
	Reason           string    `json:"reason"`
	RequiresApproval bool      `json:"requires_approval"`
	Status           string    `json:"status"`            // pending, approved, rejected, logged
	Timestamp        time.Time `json:"timestamp"`
}

type Engine struct {
	mu        sync.RWMutex
	decisions []Decision
}

// NewEngine creates a new Decision Engine.
func NewEngine() *Engine {
	return &Engine{
		decisions: make([]Decision, 0),
	}
}

// AddDecision registers a new recommendation.
func (e *Engine) AddDecision(d Decision) {
	e.mu.Lock()
	defer e.mu.Unlock()

	e.decisions = append(e.decisions, d)
}

// GetDecisions returns all recorded recommendations.
func (e *Engine) GetDecisions() []Decision {
	e.mu.RLock()
	defer e.mu.RUnlock()

	copied := make([]Decision, len(e.decisions))
	copy(copied, e.decisions)
	return copied
}

// ApproveDecision approves a pending decision.
func (e *Engine) ApproveDecision(id string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()

	for i, d := range e.decisions {
		if d.ID == id && d.Status == "pending" {
			e.decisions[i].Status = "approved"
			return true
		}
	}
	return false
}

// RejectDecision rejects a pending decision.
func (e *Engine) RejectDecision(id string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()

	for i, d := range e.decisions {
		if d.ID == id && d.Status == "pending" {
			e.decisions[i].Status = "rejected"
			return true
		}
	}
	return false
}
