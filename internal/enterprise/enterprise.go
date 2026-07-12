package enterprise

import (
	"fmt"
	"sync"

	"security-core/internal/logger"
)

type AgentNode struct {
	ID            string `json:"id"`
	Group         string `json:"group"` // production, development
	IP            string `json:"ip"`
	PolicyApplied string `json:"policy_applied"`
	Status        string `json:"status"` // active, disconnected
}

type ClusterManager struct {
	mu     sync.Mutex
	log    *logger.Logger
	agents map[string]AgentNode
}

func NewClusterManager(log *logger.Logger) *ClusterManager {
	return &ClusterManager{
		log:    log.WithComponent("enterprise-cluster-manager"),
		agents: make(map[string]AgentNode),
	}
}

// RegisterAgentNode enrolls a remote system into the cluster inventory.
func (c *ClusterManager) RegisterAgentNode(id string, group string, ip string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.agents[id] = AgentNode{
		ID:            id,
		Group:         group,
		IP:            ip,
		PolicyApplied: "default_policy",
		Status:        "active",
	}
}

// AssignGroupPolicy deploys policy rules to a group of security agent nodes.
func (c *ClusterManager) AssignGroupPolicy(group string, policyName string) int {
	c.mu.Lock()
	defer c.mu.Unlock()

	count := 0
	for id, a := range c.agents {
		if a.Group == group {
			a.PolicyApplied = policyName
			c.agents[id] = a
			count++
		}
	}
	c.log.Info(fmt.Sprintf("Deployed security policy %s to %d agents in group %s", policyName, count, group), nil)
	return count
}

func (c *ClusterManager) GetAgents() []AgentNode {
	c.mu.Lock()
	defer c.mu.Unlock()

	list := make([]AgentNode, 0, len(c.agents))
	for _, a := range c.agents {
		list = append(list, a)
	}
	return list
}
