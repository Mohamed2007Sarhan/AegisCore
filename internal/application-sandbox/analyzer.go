package sandbox

import (
	"fmt"
	"strings"
	"time"

	"security-core/internal/agents"
	"security-core/internal/risk"
)

type ThreatAnalyzer struct {
	riskEngine *risk.RiskEngine
}

func NewThreatAnalyzer() *ThreatAnalyzer {
	return &ThreatAnalyzer{
		riskEngine: risk.NewRiskEngine(),
	}
}

// Analyze evaluates a sandbox instance behavior to compute a unified Threat RiskScore.
func (a *ThreatAnalyzer) Analyze(sb *Sandbox) risk.RiskScore {
	sb.mu.Lock()
	behaviorCount := len(sb.BehaviorLog)
	networkCount := len(sb.NetworkLog)
	behaviorCopy := make([]string, len(sb.BehaviorLog))
	copy(behaviorCopy, sb.BehaviorLog)
	networkCopy := make([]string, len(sb.NetworkLog))
	copy(networkCopy, sb.NetworkLog)
	sb.mu.Unlock()

	scoreWeight := 0
	reasons := []string{}
	evidence := []string{}

	hasPersistence := false
	hasC2Connection := false
	hasModifiedFiles := false

	for _, log := range behaviorCopy {
		logLower := strings.ToLower(log)
		if strings.Contains(logLower, "persistent") || strings.Contains(logLower, "startup") {
			hasPersistence = true
		}
		if strings.Contains(logLower, "created") {
			hasModifiedFiles = true
		}
	}

	for _, log := range networkCopy {
		if strings.Contains(strings.ToLower(log), "blocked") {
			hasC2Connection = true
		}
	}

	// Dynamic Sandbox Scoring Criteria
	if hasPersistence {
		scoreWeight += 4
		reasons = append(reasons, "Application attempted system persistence (autostart registry/startup folders)")
	}
	if hasC2Connection {
		scoreWeight += 5
		reasons = append(reasons, "Application attempted communication with known malicious command & control domain")
	}
	if hasModifiedFiles {
		scoreWeight += 2
		reasons = append(reasons, "Application modified files inside sandbox directory")
	}

	if behaviorCount >= 5 {
		scoreWeight += 1
	}

	finalScore := scoreWeight
	if finalScore > 10 {
		finalScore = 10
	}
	if finalScore < 1 && (behaviorCount > 0 || networkCount > 0) {
		finalScore = 1
	}

	severity := "info"
	if finalScore >= 8 {
		severity = "critical"
	} else if finalScore >= 5 {
		severity = "high"
	} else if finalScore >= 3 {
		severity = "medium"
	}

	reasonStr := "Normal application runtime parameters observed"
	if len(reasons) > 0 {
		reasonStr = strings.Join(reasons, " | ")
	}

	// Merge evidence strings
	for _, l := range behaviorCopy {
		evidence = append(evidence, "behavior:"+l)
	}
	for _, l := range networkCopy {
		evidence = append(evidence, "network:"+l)
	}

	return risk.RiskScore{
		Score:          finalScore,
		Severity:       severity,
		Confidence:     "high",
		Reason:         reasonStr,
		AffectedAssets: []string{"sandbox-environment"},
		Evidence:       evidence,
	}
}

// SandboxAgent conforms to agents.Agent contract for analyzing virtual workspace runs.
type SandboxAgent struct {
	name string
}

func NewSandboxAgent() *SandboxAgent {
	return &SandboxAgent{
		name: "Sandbox Analysis Agent",
	}
}

func (a *SandboxAgent) Name() string { return a.name }

func (a *SandboxAgent) AnalyzeSandbox(sb *Sandbox, riskScore risk.RiskScore) agents.AgentMessage {
	analysis := fmt.Sprintf("AI Sandbox Analysis for %s: Calculated threat risk score = %d/10. Explanation: %s. Recommendations: Keep process isolated. Rollback workspace changes immediately.",
		filepathBase(sb.ExePath), riskScore.Score, riskScore.Reason)

	return agents.AgentMessage{
		ID:        fmt.Sprintf("msg-sb-%d", time.Now().UnixNano()),
		Sender:    a.name,
		Recipient: "Security Commander",
		Content:   analysis,
		ContextID: sb.ID,
		Timestamp: time.Now(),
	}
}

func filepathBase(path string) string {
	parts := strings.Split(path, "/")
	if len(parts) == 1 {
		parts = strings.Split(path, "\\")
	}
	return parts[len(parts)-1]
}
