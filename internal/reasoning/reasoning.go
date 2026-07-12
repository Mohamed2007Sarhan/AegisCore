package reasoning

import (
	"fmt"
	"strings"

	"security-core/internal/logger"
)

type SecurityExplanation struct {
	Summary     string   `json:"summary"`
	ThreatLevel string   `json:"threat_level"`
	DangerCause string   `json:"danger_cause"`
	Evidence    []string `json:"evidence"`
	ActionPlan  string   `json:"action_plan"`
}

type Engine struct {
	log *logger.Logger
}

func NewEngine(log *logger.Logger) *Engine {
	return &Engine{
		log: log.WithComponent("security-reasoning-engine"),
	}
}

// GenerateExplanation compiles inputs to build an audit explanation for security operators.
func (e *Engine) GenerateExplanation(incidentType string, description string, cvss float64, exposure string, logs []string) SecurityExplanation {
	e.log.Info("Compiling security reasoning explanation", map[string]interface{}{
		"type": incidentType,
	})

	evidence := []string{
		fmt.Sprintf("Matched incident signature: %s", incidentType),
		fmt.Sprintf("Raw log metrics matched: %s", description),
	}
	for _, l := range logs {
		evidence = append(evidence, fmt.Sprintf("Audit log: %s", l))
	}

	threatLevel := "medium"
	dangerCause := "General threat profile detected."
	actionPlan := "Increase host audit logging and monitor traffic."

	typeLower := strings.ToLower(incidentType)
	descLower := strings.ToLower(description)

	if typeLower == "ransomware" || strings.Contains(descLower, "ransom") || strings.Contains(descLower, "encrypt") {
		threatLevel = "critical"
		dangerCause = "Process is attempting rapid file modifications with encryption file signatures, threatening system data availability."
		actionPlan = "Immediately block parent PID, isolate host network interface, and schedule emergency rollback sequence."
	} else if strings.Contains(descLower, "brute force") || strings.Contains(descLower, "ssh") {
		threatLevel = "high"
		dangerCause = "Target host is receiving unauthorized authentication requests from external pools, indicating brute-force entry attempts."
		actionPlan = "Configure active firewall rules to restrict source IP and block port access."
	}

	if exposure == "public" {
		threatLevel = "critical"
		dangerCause += " Service is exposed to the public Internet, dramatically increasing the attack surface."
	}

	return SecurityExplanation{
		Summary:     fmt.Sprintf("Security incident of type '%s' detected.", incidentType),
		ThreatLevel: threatLevel,
		DangerCause: dangerCause,
		Evidence:    evidence,
		ActionPlan:  actionPlan,
	}
}
