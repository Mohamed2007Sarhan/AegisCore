package threat_hunting

import (
	"strings"

	"security-core/internal/logger"
)

type ThreatHuntReport struct {
	Technique      string   `json:"technique"`
	MITREID        string   `json:"mitre_id"`
	Evidence       []string `json:"evidence"`
	Risk           string   `json:"risk"`
	Recommendation string   `json:"recommendation"`
}

type Engine struct {
	log *logger.Logger
}

func NewEngine(log *logger.Logger) *Engine {
	return &Engine{
		log: log.WithComponent("threat-hunting-engine"),
	}
}

// ConductThreatHunt parses system audit logs to detect attacker techniques mapped to MITRE ATT&CK.
func (e *Engine) ConductThreatHunt(logs []string) []ThreatHuntReport {
	e.log.Info("Executing MITRE ATT&CK threat hunt sweeps across host telemetry...", nil)
	var reports []ThreatHuntReport

	for _, l := range logs {
		lLower := strings.ToLower(l)
		if strings.Contains(lLower, "brute force") || strings.Contains(lLower, "failed password") {
			reports = append(reports, ThreatHuntReport{
				Technique:      "Brute Force",
				MITREID:        "T1110",
				Evidence:       []string{l},
				Risk:           "high",
				Recommendation: "Restrict SSH ports, apply Fail2ban configurations, or enforce CrowdSec IP block policies.",
			})
		} else if strings.Contains(lLower, "privilege") || strings.Contains(lLower, "sudo") || strings.Contains(lLower, "setuid") {
			reports = append(reports, ThreatHuntReport{
				Technique:      "Exploitation for Privilege Escalation",
				MITREID:        "T1068",
				Evidence:       []string{l},
				Risk:           "high",
				Recommendation: "Apply latest kernel security updates and audit sudoers file permissions.",
			})
		} else if strings.Contains(lLower, "encrypt") || strings.Contains(lLower, "locked") || strings.Contains(lLower, "ransom") {
			reports = append(reports, ThreatHuntReport{
				Technique:      "Data Encrypted for Impact",
				MITREID:        "T1486",
				Evidence:       []string{l},
				Risk:           "critical",
				Recommendation: "Isolate host immediately, freeze the calling PID, and invoke rollback snapshots.",
			})
		}
	}

	return reports
}
