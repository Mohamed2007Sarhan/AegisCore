package risk

import (
	"fmt"
	"strings"

	"security-core/internal/models"
)

// RiskScore represents the calculated security exposure threat score details.
type RiskScore struct {
	Score          int      `json:"score"`           // 0-10 scale
	Severity       string   `json:"severity"`        // low, medium, high, critical
	Confidence     string   `json:"confidence"`      // low, medium, high
	Reason         string   `json:"reason"`
	AffectedAssets []string `json:"affected_assets"`
	Evidence       []string `json:"evidence"`
}

type RiskEngine struct {
	// Simple lookup maps for asset classes and attack indicators
	assetValues map[string]int
}

// NewRiskEngine creates a new RiskEngine instance.
func NewRiskEngine() *RiskEngine {
	assets := map[string]int{
		"db-server":      9,
		"domain-control": 10,
		"web-server":     7,
		"workstation":    4,
	}
	return &RiskEngine{
		assetValues: assets,
	}
}

// Calculate assesses incoming events to generate a unified RiskScore (1-10 scale).
func (e *RiskEngine) Calculate(events []models.SecurityEvent, assetType string) RiskScore {
	if len(events) == 0 {
		return RiskScore{Score: 0, Severity: "info", Confidence: "low", Reason: "No events analyzed", AffectedAssets: []string{}, Evidence: []string{}}
	}

	scoreWeight := 0
	reasons := []string{}
	affectedAssets := []string{}
	evidenceList := []string{}

	if assetType != "" {
		affectedAssets = append(affectedAssets, assetType)
		// Add weight based on asset value
		if val, exists := e.assetValues[strings.ToLower(assetType)]; exists {
			scoreWeight += val / 2 // Asset weight component
		}
	}

	severityCount := map[string]int{
		"critical": 0,
		"high":     0,
		"medium":   0,
		"low":      0,
		"info":     0,
	}

	for _, evt := range events {
		severityCount[strings.ToLower(evt.Severity)]++
		evidenceList = append(evidenceList, fmt.Sprintf("%s:%s", evt.Source, evt.ID))

		// Check for specific threat indicators
		descLower := strings.ToLower(evt.Description)
		switch {
		case strings.Contains(descLower, "privilege escalation") || strings.Contains(descLower, "root"):
			scoreWeight += 6
			reasons = append(reasons, "Indicator of Privilege Escalation detected")
		case strings.Contains(descLower, "brute force") || strings.Contains(descLower, "failed password"):
			scoreWeight += 3
			reasons = append(reasons, "Indicator of Authentication Brute Force detected")
		case strings.Contains(descLower, "exploit") || strings.Contains(descLower, "cve"):
			scoreWeight += 8
			reasons = append(reasons, "Indicator of Known Exploitation attempt detected")
		case evt.Source == "crowdsec":
			scoreWeight += 4
			reasons = append(reasons, "Source IP has active malicious reputation (CrowdSec)")
		}
	}

	// Calculate severity component
	scoreWeight += severityCount["critical"] * 5
	scoreWeight += severityCount["high"] * 4
	scoreWeight += severityCount["medium"] * 2
	scoreWeight += severityCount["low"] * 1

	// Frequency multiplier: scale weight if multiple events exist
	if len(events) >= 10 {
		scoreWeight += 3
		reasons = append(reasons, "High frequency alert spike detected")
	} else if len(events) >= 5 {
		scoreWeight += 1
		reasons = append(reasons, "Moderate frequency alert activity")
	}

	// Normalize score to 0-10 scale
	finalScore := scoreWeight
	if finalScore > 10 {
		finalScore = 10
	}
	if finalScore < 1 && len(events) > 0 {
		finalScore = 1
	}

	// Determine confidence level
	confidence := "low"
	switch {
	case len(events) >= 5:
		confidence = "high"
	case len(events) >= 2:
		confidence = "medium"
	default:
		confidence = "low"
	}

	// Determine unified severity level
	severity := "info"
	switch {
	case finalScore >= 9:
		severity = "critical"
	case finalScore >= 7:
		severity = "high"
	case finalScore >= 4:
		severity = "medium"
	case finalScore >= 1:
		severity = "low"
	default:
		severity = "info"
	}

	var reasonStr string
	if len(reasons) > 0 {
		// Deduplicate reasons
		uniqueReasons := make(map[string]bool)
		var deduplicated []string
		for _, r := range reasons {
			if !uniqueReasons[r] {
				uniqueReasons[r] = true
				deduplicated = append(deduplicated, r)
			}
		}
		reasonStr = strings.Join(deduplicated, " | ")
	} else {
		reasonStr = "Standard security log patterns matched"
	}

	return RiskScore{
		Score:          finalScore,
		Severity:       severity,
		Confidence:     confidence,
		Reason:         reasonStr,
		AffectedAssets: affectedAssets,
		Evidence:       evidenceList,
	}
}
