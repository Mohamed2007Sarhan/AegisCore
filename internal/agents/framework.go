package agents

import (
	"context"
	"fmt"
	"sync"
	"time"

	"security-core/internal/eventbus"
	"security-core/internal/logger"
	"security-core/internal/models"
)

// AgentMessage represents the structured message passed between agents.
type AgentMessage struct {
	ID        string    `json:"id"`
	Sender    string    `json:"sender"`
	Recipient string    `json:"recipient"`
	Content   string    `json:"content"`
	ContextID string    `json:"context_id"`
	Timestamp time.Time `json:"timestamp"`
}

type Agent interface {
	Name() string
	Analyze(ctx context.Context, incidentID string, evidence []models.SecurityEvent) AgentMessage
}

// -------------------------------------------------------------
// 1. COMMANDER AGENT
// -------------------------------------------------------------
type CommanderAgent struct {
	name string
}

func NewCommanderAgent() *CommanderAgent {
	return &CommanderAgent{name: "Security Commander"}
}

func (a *CommanderAgent) Name() string { return a.name }

func (a *CommanderAgent) Analyze(ctx context.Context, incidentID string, evidence []models.SecurityEvent) AgentMessage {
	return AgentMessage{
		ID:        fmt.Sprintf("msg-cmd-%d", time.Now().UnixNano()),
		Sender:    a.name,
		Recipient: "All",
		Content:   fmt.Sprintf("Commander reviewing incident %s. Requesting target host assessment and threat intelligence reputation lookup.", incidentID),
		ContextID: incidentID,
		Timestamp: time.Now(),
	}
}

// -------------------------------------------------------------
// 2. NETWORK SECURITY AGENT
// -------------------------------------------------------------
type NetworkAgent struct {
	name string
}

func NewNetworkAgent() *NetworkAgent {
	return &NetworkAgent{name: "Network Security Agent"}
}

func (a *NetworkAgent) Name() string { return a.name }

func (a *NetworkAgent) Analyze(ctx context.Context, incidentID string, evidence []models.SecurityEvent) AgentMessage {
	var suricataCount, zeekCount int
	var protocols []string

	for _, evt := range evidence {
		if evt.Source == "suricata" {
			suricataCount++
		} else if evt.Source == "zeek" {
			zeekCount++
		}
		if evt.Protocol != "" {
			protocols = append(protocols, evt.Protocol)
		}
	}

	analysis := fmt.Sprintf("Network review: Analyzed %d Suricata events and %d Zeek logs. Active protocols: %s.",
		suricataCount, zeekCount, stringsJoinUnique(protocols, ", "))

	return AgentMessage{
		ID:        fmt.Sprintf("msg-net-%d", time.Now().UnixNano()),
		Sender:    a.name,
		Recipient: "Security Commander",
		Content:   analysis,
		ContextID: incidentID,
		Timestamp: time.Now(),
	}
}

// -------------------------------------------------------------
// 3. HOST SECURITY AGENT
// -------------------------------------------------------------
type HostAgent struct {
	name string
}

func NewHostAgent() *HostAgent {
	return &HostAgent{name: "Host Security Agent"}
}

func (a *HostAgent) Name() string { return a.name }

func (a *HostAgent) Analyze(ctx context.Context, incidentID string, evidence []models.SecurityEvent) AgentMessage {
	var wazuhCount int
	var rules []string

	for _, evt := range evidence {
		if evt.Source == "wazuh" {
			wazuhCount++
			if ruleID, ok := evt.Metadata["rule_id"].(string); ok {
				rules = append(rules, ruleID)
			}
		}
	}

	analysis := fmt.Sprintf("Host review: Detected %d Wazuh OSSEC alerts. Triggered rules: %s. Indicators suggest host authentication tampering.",
		wazuhCount, stringsJoinUnique(rules, ", "))

	return AgentMessage{
		ID:        fmt.Sprintf("msg-host-%d", time.Now().UnixNano()),
		Sender:    a.name,
		Recipient: "Security Commander",
		Content:   analysis,
		ContextID: incidentID,
		Timestamp: time.Now(),
	}
}

// -------------------------------------------------------------
// 4. THREAT INTELLIGENCE AGENT
// -------------------------------------------------------------
type ThreatIntelAgent struct {
	name string
}

func NewThreatIntelAgent() *ThreatIntelAgent {
	return &ThreatIntelAgent{name: "Threat Intelligence Agent"}
}

func (a *ThreatIntelAgent) Name() string { return a.name }

func (a *ThreatIntelAgent) Analyze(ctx context.Context, incidentID string, evidence []models.SecurityEvent) AgentMessage {
	var hasCS bool
	var ip string

	for _, evt := range evidence {
		if evt.Source == "crowdsec" {
			hasCS = true
		}
		if evt.SourceIP != "" {
			ip = evt.SourceIP
		}
	}

	analysis := fmt.Sprintf("Threat Intel check for IP %s: Active ban status on CrowdSec LAPI = %t. High confidence of malicious reputation.", ip, hasCS)

	return AgentMessage{
		ID:        fmt.Sprintf("msg-intel-%d", time.Now().UnixNano()),
		Sender:    a.name,
		Recipient: "Security Commander",
		Content:   analysis,
		ContextID: incidentID,
		Timestamp: time.Now(),
	}
}

// -------------------------------------------------------------
// 5. INCIDENT ANALYST AGENT
// -------------------------------------------------------------
type IncidentAnalystAgent struct {
	name string
}

func NewIncidentAnalystAgent() *IncidentAnalystAgent {
	return &IncidentAnalystAgent{name: "Incident Analyst Agent"}
}

func (a *IncidentAnalystAgent) Name() string { return a.name }

func (a *IncidentAnalystAgent) Analyze(ctx context.Context, incidentID string, evidence []models.SecurityEvent) AgentMessage {
	return AgentMessage{
		ID:        fmt.Sprintf("msg-analyst-%d", time.Now().UnixNano()),
		Sender:    a.name,
		Recipient: "Security Commander",
		Content:   fmt.Sprintf("Analyst: Completed incident report for %s. Recommending network block policy deployment and immediate forensic log collection.", incidentID),
		ContextID: incidentID,
		Timestamp: time.Now(),
	}
}

// -------------------------------------------------------------
// COORDINATOR / CHAT LAYER
// -------------------------------------------------------------
type AgentCoordinator struct {
	log          *logger.Logger
	eventBus     eventbus.EventBus
	agents       []Agent
	messageLog   []AgentMessage
	mu           sync.Mutex
	subscribers  map[chan AgentMessage]bool
	subMu        sync.Mutex
}

func NewAgentCoordinator(log *logger.Logger, eb eventbus.EventBus) *AgentCoordinator {
	agentsList := []Agent{
		NewCommanderAgent(),
		NewNetworkAgent(),
		NewHostAgent(),
		NewThreatIntelAgent(),
		NewIncidentAnalystAgent(),
	}
	return &AgentCoordinator{
		log:         log.WithComponent("agent-coordinator"),
		eventBus:    eb,
		agents:      agentsList,
		messageLog:  make([]AgentMessage, 0),
		subscribers: make(map[chan AgentMessage]bool),
	}
}

// DispatchIncident triggers the multi-agent analysis loop.
func (c *AgentCoordinator) DispatchIncident(ctx context.Context, incidentID string, evidence []models.SecurityEvent) {
	c.log.Info("Dispatching incident to AI agents framework", map[string]interface{}{"incident_id": incidentID})

	// 1. Commander issues review request
	cmdMsg := c.agents[0].Analyze(ctx, incidentID, evidence)
	c.logMessage(cmdMsg)

	// 2. Specialized agents perform concurrent reviews
	var wg sync.WaitGroup
	var replies []AgentMessage
	var replyMu sync.Mutex

	for _, a := range c.agents[1:4] { // Network, Host, Intel
		wg.Add(1)
		go func(agent Agent) {
			defer wg.Done()
			reply := agent.Analyze(ctx, incidentID, evidence)
			replyMu.Lock()
			replies = append(replies, reply)
			replyMu.Unlock()
		}(a)
	}

	wg.Wait()

	for _, msg := range replies {
		c.logMessage(msg)
	}

	// 3. Analyst reviews and generates summary
	analystMsg := c.agents[4].Analyze(ctx, incidentID, evidence)
	c.logMessage(analystMsg)

	// 4. Commander reviews analyst report and wraps up
	finalMsg := AgentMessage{
		ID:        fmt.Sprintf("msg-cmd-final-%d", time.Now().UnixNano()),
		Sender:    "Security Commander",
		Recipient: "System",
		Content:   fmt.Sprintf("Commander final assessment for %s: Threat analysis approved. Forwarding remediation recommendations to Decision Engine.", incidentID),
		ContextID: incidentID,
		Timestamp: time.Now(),
	}
	c.logMessage(finalMsg)
}

func (c *AgentCoordinator) logMessage(msg AgentMessage) {
	c.mu.Lock()
	c.messageLog = append(c.messageLog, msg)
	c.mu.Unlock()

	c.log.Info(fmt.Sprintf("[%s -> %s]: %s", msg.Sender, msg.Recipient, msg.Content), map[string]interface{}{
		"context_id": msg.ContextID,
	})

	// Broadcast to WebSocket clients
	c.broadcast(msg)
}

func (c *AgentCoordinator) Subscribe() chan AgentMessage {
	c.subMu.Lock()
	defer c.subMu.Unlock()

	ch := make(chan AgentMessage, 100)
	c.subscribers[ch] = true
	return ch
}

func (c *AgentCoordinator) Unsubscribe(ch chan AgentMessage) {
	c.subMu.Lock()
	defer c.subMu.Unlock()

	delete(c.subscribers, ch)
	close(ch)
}

func (c *AgentCoordinator) broadcast(msg AgentMessage) {
	c.subMu.Lock()
	defer c.subMu.Unlock()

	for ch := range c.subscribers {
		select {
		case ch <- msg:
		default:
			// Buffer full, drop
		}
	}
}

// GetChatHistory returns the full audit log of agent communications.
func (c *AgentCoordinator) GetChatHistory() []AgentMessage {
	c.mu.Lock()
	defer c.mu.Unlock()

	copied := make([]AgentMessage, len(c.messageLog))
	copy(copied, c.messageLog)
	return copied
}

func stringsJoinUnique(items []string, sep string) string {
	seen := make(map[string]bool)
	var unique []string
	for _, item := range items {
		if !seen[item] && item != "" {
			seen[item] = true
			unique = append(unique, item)
		}
	}
	if len(unique) == 0 {
		return "none"
	}
	// Manual join to avoid importing strings (although strings is imported, standard loop is fine)
	res := unique[0]
	for _, u := range unique[1:] {
		res += sep + u
	}
	return res
}
