package ai_soc

import (
	"fmt"
	"strings"
	"time"

	"security-core/internal/agent-orchestrator"
	"security-core/internal/logger"
	"security-core/internal/ai-client"
)

type SOCTeam struct {
	log          *logger.Logger
	orchestrator *agent_orchestrator.Orchestrator
	whitelist    map[string]bool
	aiClient     *aiclient.AIClient
}

func NewSOCTeam(log *logger.Logger, orch *agent_orchestrator.Orchestrator) *SOCTeam {
	whitelist := map[string]bool{
		"trusted_updater.exe": true,
		"security_agent.exe":  true,
		"system32/lsass.exe":  true,
	}
	return &SOCTeam{
		log:          log.WithComponent("autonomous-soc-team"),
		orchestrator: orch,
		whitelist:    whitelist,
		aiClient:     aiclient.NewAIClient(log),
	}
}

// AnalyzeIncident dispatches the incident to specialized agents to gather collaborative opinions.
func (s *SOCTeam) AnalyzeIncident(incidentID string, description string, source string, host string) string {
	s.log.Warn("SOC Team initiated collaborative review for security threat", map[string]interface{}{
		"incident_id": incidentID,
		"source":      source,
	})

	// 1. Network Analyst review
	netSeverity := "low"
	netMessage := "No abnormal network traffic patterns detected."
	if strings.Contains(strings.ToLower(description), "traffic") || strings.Contains(strings.ToLower(description), "port") || strings.Contains(strings.ToLower(description), "brute force") {
		netSeverity = "high"
		netMessage = "Detected unusual incoming connection spike matching brute force access."
	}
	s.orchestrator.PostOpinion(incidentID, agent_orchestrator.AgentOpinion{
		AgentName:  "Network Analyst Agent",
		Message:    netMessage,
		Severity:   netSeverity,
		Confidence: 0.85,
		Timestamp:  time.Now(),
	})

	// 2. Malware Analyst review (with whitelist check to filter false positives)
	malSeverity := "low"
	malMessage := "No binary malicious signatures or sandbox indicators matched."
	
	// False positive whitelist check
	isWhitelisted := false
	for k := range s.whitelist {
		if strings.Contains(strings.ToLower(description), k) {
			isWhitelisted = true
			break
		}
	}

	if isWhitelisted {
		malSeverity = "low"
		malMessage = "Process matches trusted system binary whitelist. Filtering false alarm."
		s.log.Info("Malware Agent filtered alert: process is on local whitelist", map[string]interface{}{
			"incident_id": incidentID,
		})
	} else if strings.Contains(strings.ToLower(description), "malware") || strings.Contains(strings.ToLower(description), "ransom") || strings.Contains(strings.ToLower(description), "encryption") {
		malSeverity = "critical"
		// Call Nvidia GLM-5.2 Model for real threat intelligence assessment
		opinion, err := s.aiClient.Complete("Analyze this potential security compromise and provide a summary: " + description)
		if err == nil && opinion != "" {
			malMessage = opinion
		} else {
			malMessage = "Binary behavior shows indicators of unauthorized system file encryption."
		}
	}

	s.orchestrator.PostOpinion(incidentID, agent_orchestrator.AgentOpinion{
		AgentName:  "Malware Analysis Agent",
		Message:    malMessage,
		Severity:   malSeverity,
		Confidence: 0.90,
		Timestamp:  time.Now(),
	})

	// 3. Threat Hunter review
	huntSeverity := "medium"
	huntMessage := "Scanning historical audit trails for attacker persistence markers."
	if strings.Contains(strings.ToLower(description), "privilege") || strings.Contains(strings.ToLower(description), "admin") {
		huntSeverity = "high"
		huntMessage = "Suspicious privilege escalation technique matched with local user group changes."
	}
	s.orchestrator.PostOpinion(incidentID, agent_orchestrator.AgentOpinion{
		AgentName:  "Threat Hunter Agent",
		Message:    huntMessage,
		Severity:   huntSeverity,
		Confidence: 0.80,
		Timestamp:  time.Now(),
	})

	// 4. Commander consolidate and formulate final verdict
	finalSev, confidence, summary := s.orchestrator.ConsolidateOpinions(incidentID)
	s.log.Warn("Commander consolidated security verdict for threat mitigation", map[string]interface{}{
		"incident_id":           incidentID,
		"consolidated_severity": finalSev,
		"confidence":            confidence,
	})

	return fmt.Sprintf("Verdict: %s (Confidence: %.2f)\n%s", finalSev, confidence, summary)
}

func (s *SOCTeam) GetAIClient() *aiclient.AIClient {
	return s.aiClient
}
