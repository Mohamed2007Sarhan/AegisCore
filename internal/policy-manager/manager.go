package policy_manager

import (
	"fmt"
	"sync"
	"time"

	"security-core/internal/logger"
)

type PolicyRule struct {
	ID        string    `json:"id"`
	Action    string    `json:"action"` // block_ip, increase_monitoring, isolate_host
	Target    string    `json:"target"` // e.g. "192.168.1.100"
	CreatedBy string    `json:"created_by"`
	Timestamp time.Time `json:"timestamp"`
}

type PolicyManager struct {
	mu           sync.RWMutex
	log          *logger.Logger
	rules        []PolicyRule
	deployments  map[string]map[string]string // RuleID -> AgentID -> Status (pending, active, error)
}

func NewPolicyManager(log *logger.Logger) *PolicyManager {
	return &PolicyManager{
		log:         log.WithComponent("policy-manager"),
		rules:       make([]PolicyRule, 0),
		deployments: make(map[string]map[string]string),
	}
}

// AddRule registers a new central security policy.
func (p *PolicyManager) AddRule(action string, target string, user string) PolicyRule {
	p.mu.Lock()
	defer p.mu.Unlock()

	rule := PolicyRule{
		ID:        fmt.Sprintf("pol-%d", time.Now().UnixNano()),
		Action:    action,
		Target:    target,
		CreatedBy: user,
		Timestamp: time.Now(),
	}

	p.rules = append(p.rules, rule)
	p.deployments[rule.ID] = make(map[string]string)

	p.log.Warn("Registered new global policy rule", map[string]interface{}{
		"rule_id": rule.ID,
		"action":  action,
		"target":  target,
		"user":    user,
	})

	return rule
}

// DeployPolicy distributes rule status across targeted agent nodes.
func (p *PolicyManager) DeployPolicy(ruleID string, agentIDs []string) {
	p.mu.Lock()
	defer p.mu.Unlock()

	agentsStatus, exists := p.deployments[ruleID]
	if !exists {
		return
	}

	for _, aid := range agentIDs {
		agentsStatus[aid] = "pending"
		p.log.Info("Distributing policy deployment request to remote agent", map[string]interface{}{
			"rule_id":  ruleID,
			"agent_id": aid,
		})
	}
}

// AcknowledgePolicy updates status checks.
func (p *PolicyManager) AcknowledgePolicy(ruleID string, agentID string, success bool) {
	p.mu.Lock()
	defer p.mu.Unlock()

	agentsStatus, exists := p.deployments[ruleID]
	if !exists {
		return
	}

	status := "active"
	if !success {
		status = "error"
	}

	agentsStatus[agentID] = status
	p.log.Info("Acknowledged remote agent policy deployment response", map[string]interface{}{
		"rule_id":  ruleID,
		"agent_id": agentID,
		"status":   status,
	})
}

// GetRules returns the list of active central rules.
func (p *PolicyManager) GetRules() []PolicyRule {
	p.mu.RLock()
	defer p.mu.RUnlock()

	copied := make([]PolicyRule, len(p.rules))
	copy(copied, p.rules)
	return copied
}

// GetDeployments returns deployment statuses for a rule.
func (p *PolicyManager) GetDeployments(ruleID string) map[string]string {
	p.mu.RLock()
	defer p.mu.RUnlock()

	orig, exists := p.deployments[ruleID]
	if !exists {
		return nil
	}

	copied := make(map[string]string)
	for k, v := range orig {
		copied[k] = v
	}
	return copied
}
