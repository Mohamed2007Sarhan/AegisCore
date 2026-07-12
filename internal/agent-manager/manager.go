package agentmanager

import (
	"errors"
	"sync"

	"security-core/internal/logger"
)

type AgentConfig struct {
	Name            string   `json:"name"`
	Purpose         string   `json:"purpose"`
	Role            string   `json:"role"`
	Permissions     []string `json:"permissions"`
	AIModel         string   `json:"ai_model"`
	ExecutionPolicy string   `json:"execution_policy"` // "analysis_only", "sandbox_first", "automatic"
}

type AgentManager struct {
	mu     sync.RWMutex
	log    *logger.Logger
	agents map[string]AgentConfig
}

func NewAgentManager(log *logger.Logger) *AgentManager {
	am := &AgentManager{
		log:    log.WithComponent("agent-manager"),
		agents: make(map[string]AgentConfig),
	}

	// Bootstrap standard agents
	am.agents["threat-hunter"] = AgentConfig{
		Name:            "Threat Hunter Agent",
		Purpose:         "Analyze suspicious connection patterns and alert indices",
		Role:            "Security Analyst",
		Permissions:     []string{"read_logs", "analyze_events"},
		AIModel:         "AegisCore-LLM-v1",
		ExecutionPolicy: "analysis_only",
	}

	am.agents["malware-analyst"] = AgentConfig{
		Name:            "Malware Analyst Agent",
		Purpose:         "Examines suspicious payload rates and ransomware signatures",
		Role:            "Incident Responder",
		Permissions:     []string{"read_logs", "analyze_events", "quarantine_process"},
		AIModel:         "AegisCore-LLM-v1",
		ExecutionPolicy: "sandbox_first",
	}

	return am
}

func (am *AgentManager) GetAgents() []AgentConfig {
	am.mu.RLock()
	defer am.mu.RUnlock()

	list := make([]AgentConfig, 0, len(am.agents))
	for _, a := range am.agents {
		list = append(list, a)
	}
	return list
}

func (am *AgentManager) ConfigureAgentPolicy(name, policy string) error {
	am.mu.Lock()
	defer am.mu.Unlock()

	agent, exists := am.agents[name]
	if !exists {
		return errors.New("agent not found")
	}

	agent.ExecutionPolicy = policy
	am.agents[name] = agent
	am.log.Warn("AI Agent execution policy mutated", map[string]interface{}{"agent": name, "policy": policy})
	return nil
}

func (am *AgentManager) VerifyDecision(agentName, action string) (string, error) {
	am.mu.RLock()
	defer am.mu.RUnlock()

	agent, exists := am.agents[agentName]
	if !exists {
		return "blocked", errors.New("unrecognized agent request")
	}

	// Check permission bounds
	hasPermission := false
	for _, perm := range agent.Permissions {
		if perm == action {
			hasPermission = true
			break
		}
	}
	if !hasPermission && agent.ExecutionPolicy != "automatic" {
		am.log.Error("Agent action blocked: insufficient permission boundaries", map[string]interface{}{"agent": agentName, "attempted_action": action})
		return "blocked", errors.New("agent has insufficient permission scope for this action")
	}

	// Apply execution policies
	switch agent.ExecutionPolicy {
	case "analysis_only":
		am.log.Info("Agent decision locked by policy (Analysis Only mode)", map[string]interface{}{"agent": agentName, "action": action})
		return "recommend_only", nil
	case "sandbox_first":
		am.log.Info("Agent decision redirected to Sandbox First verification", map[string]interface{}{"agent": agentName, "action": action})
		return "sandbox_verification", nil
	case "automatic":
		am.log.Warn("Agent decision auto-executed via Automatic policy", map[string]interface{}{"agent": agentName, "action": action})
		return "executed", nil
	}

	return "blocked", nil
}
